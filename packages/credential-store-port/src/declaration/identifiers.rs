//! Closed-set canonical `ALL`, `name`, `tag`, width projection/admission, finality, crash-repetition, and operation classification methods for [`super`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, OutputSlotCustodyMode,
};
use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind,
};
use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUsePayloadKind};

use super::interface::{
    CredentialStoreCrashRepetitionPolicy, CredentialStoreDeclarationError,
    CredentialStoreFinalityMode, CredentialStoreIdentifier, CredentialStoreInnerSelectionPolicy,
    CredentialStoreInputSlot, CredentialStoreOperationKind, CredentialStoreOutputSlot,
    CredentialStorePostEffectRefusalCapability, CredentialStoreSlotRelation,
    WRAPPING_KEY_256_BYTE_LENGTH, WRAPPING_KEY_512_BYTE_LENGTH, WrappingKeySlotLifecycleState,
    WrappingKeyWidthAdmissionReturn, WrappingKeyWidthClass,
};

impl CredentialStoreIdentifier {
    /// All closed [`CredentialStoreIdentifier`] variants in strictly ascending `Ord` and `tag` order.
    pub const ALL: [Self; 3] = [
        Self::MacosKeychain,
        Self::WindowsDpapi,
        Self::LinuxSecretService,
    ];

    /// Returns the canonical lowercase snake-case spelling of this operating-system keystore member.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MacosKeychain => "macos_keychain",
            Self::WindowsDpapi => "windows_dpapi",
            Self::LinuxSecretService => "linux_secret_service",
        }
    }

    /// Returns the distinct nonzero `u8` framing discriminant tag (`1_u8..=3_u8`).
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::MacosKeychain => 1_u8,
            Self::WindowsDpapi => 2_u8,
            Self::LinuxSecretService => 3_u8,
        }
    }
}

impl WrappingKeyWidthClass {
    /// All closed [`WrappingKeyWidthClass`] variants in strictly ascending `Ord` and `tag` order.
    pub const ALL: [Self; 2] = [Self::Bits256, Self::Bits512];

    /// Returns the canonical lowercase snake-case spelling of this wrapping-key width class.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Bits256 => "wrapping_key_256_bit",
            Self::Bits512 => "wrapping_key_512_bit",
        }
    }

    /// Returns the distinct nonzero `u8` framing discriminant tag (`1_u8..=2_u8`).
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Bits256 => 1_u8,
            Self::Bits512 => 2_u8,
        }
    }

    /// Returns the exact symmetric wrapping-key byte length (`32` for `Bits256`, `64` for `Bits512`).
    #[must_use]
    pub const fn declared_byte_length(self) -> usize {
        match self {
            Self::Bits256 => WRAPPING_KEY_256_BYTE_LENGTH,
            Self::Bits512 => WRAPPING_KEY_512_BYTE_LENGTH,
        }
    }

    /// Projects the corresponding [`SecretFormDescriptor::WrappingKey`] for this width class.
    #[must_use]
    pub const fn secret_form_descriptor(self) -> SecretFormDescriptor {
        SecretFormDescriptor::WrappingKey {
            declared_byte_length: self.declared_byte_length(),
        }
    }

    /// Projects the corresponding [`SingleUseFormDescriptor::Unscoped`] wrapping [`Self::secret_form_descriptor`].
    #[must_use]
    pub const fn single_use_form_descriptor(self) -> SingleUseFormDescriptor {
        SingleUseFormDescriptor::Unscoped {
            secret_form: self.secret_form_descriptor(),
        }
    }

    /// Admits a [`SecretFormDescriptor`] into a [`WrappingKeyWidthClass`], refusing memory-only secrets, non-wrapping custody secrets, and unsupported widths.
    pub const fn admit_secret_form(
        secret_form: SecretFormDescriptor,
    ) -> WrappingKeyWidthAdmissionReturn {
        match secret_form.custody_class() {
            SecretCustodyClass::MemoryOnly => Err(
                CredentialStoreDeclarationError::MemoryOnlySecretMaterialForbidden {
                    material_kind: secret_form.material_kind(),
                },
            ),
            SecretCustodyClass::CustodyProtected => match secret_form.material_kind() {
                SecretMaterialKind::WrappingKey => match secret_form.declared_byte_length() {
                    WRAPPING_KEY_256_BYTE_LENGTH => Ok(Self::Bits256),
                    WRAPPING_KEY_512_BYTE_LENGTH => Ok(Self::Bits512),
                    declared_byte_length => Err(
                        CredentialStoreDeclarationError::UnsupportedWrappingKeyByteLength {
                            declared_byte_length,
                        },
                    ),
                },
                SecretMaterialKind::IdentitySigningKey
                | SecretMaterialKind::PostQuantumAnchorKey
                | SecretMaterialKind::RecipientEnvelopeSecret
                | SecretMaterialKind::IssuanceSecret
                | SecretMaterialKind::HolderSeed
                | SecretMaterialKind::PublisherDerivationSeed => {
                    Err(CredentialStoreDeclarationError::NonWrappingKeyMaterial {
                        material_kind: secret_form.material_kind(),
                    })
                }
                SecretMaterialKind::DecryptedCredential
                | SecretMaterialKind::PieceGroupKey
                | SecretMaterialKind::VerificationSecret
                | SecretMaterialKind::CipherState
                | SecretMaterialKind::EphemeralPairingSecret
                | SecretMaterialKind::TrapdoorSetupIntermediate
                | SecretMaterialKind::ProtocolWitness
                | SecretMaterialKind::DerivedKeyMaterial
                | SecretMaterialKind::EntropyDraw => Err(
                    CredentialStoreDeclarationError::MemoryOnlySecretMaterialForbidden {
                        material_kind: secret_form.material_kind(),
                    },
                ),
            },
        }
    }

    /// Admits a [`SingleUseFormDescriptor`] into a [`WrappingKeyWidthClass`], refusing public and credential-KEM scoped inputs and delegating unscoped secret forms to [`Self::admit_secret_form`].
    pub const fn admit_single_use_form(
        single_use_form: SingleUseFormDescriptor,
    ) -> WrappingKeyWidthAdmissionReturn {
        match single_use_form.payload_kind() {
            SingleUsePayloadKind::Public => {
                Err(CredentialStoreDeclarationError::PublicSingleUseMaterial)
            }
            SingleUsePayloadKind::Secret => match single_use_form {
                SingleUseFormDescriptor::Unscoped { secret_form } => {
                    Self::admit_secret_form(secret_form)
                }
                SingleUseFormDescriptor::AssetScoped { .. }
                | SingleUseFormDescriptor::EntitlementScoped { .. } => {
                    Err(CredentialStoreDeclarationError::ScopedSingleUseMaterial {
                        scope: single_use_form.scope(),
                    })
                }
                SingleUseFormDescriptor::PublicUnscoped { .. } => {
                    Err(CredentialStoreDeclarationError::PublicSingleUseMaterial)
                }
            },
        }
    }
}

impl WrappingKeySlotLifecycleState {
    /// All closed [`WrappingKeySlotLifecycleState`] variants in strictly ascending `Ord` and `tag` order.
    pub const ALL: [Self; 4] = [
        Self::Provisional,
        Self::Active,
        Self::CompensatedRemoved,
        Self::Retired,
    ];

    /// Returns the canonical lowercase snake-case spelling of this slot lifecycle state.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Provisional => "provisional",
            Self::Active => "active",
            Self::CompensatedRemoved => "compensated_removed",
            Self::Retired => "retired",
        }
    }

    /// Returns the distinct nonzero `u8` framing discriminant tag (`1_u8..=4_u8`).
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Provisional => 1_u8,
            Self::Active => 2_u8,
            Self::CompensatedRemoved => 3_u8,
            Self::Retired => 4_u8,
        }
    }
}

impl CredentialStoreFinalityMode {
    /// All closed [`CredentialStoreFinalityMode`] variants in strictly ascending `Ord` and `tag` order.
    pub const ALL: [Self; 2] = [Self::Compensable, Self::Resumable];

    /// Returns the canonical lowercase snake-case spelling of this finality mode.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Compensable => "compensable",
            Self::Resumable => "resumable",
        }
    }

    /// Returns the distinct nonzero `u8` framing discriminant tag (`1_u8..=2_u8`).
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Compensable => 1_u8,
            Self::Resumable => 2_u8,
        }
    }

    /// Reports whether this finality mode requires saga finalizer and rollback compensation wiring (`true` only for `Compensable`).
    #[must_use]
    pub const fn requires_saga_wiring(self) -> bool {
        match self {
            Self::Compensable => true,
            Self::Resumable => false,
        }
    }
}

impl CredentialStoreCrashRepetitionPolicy {
    /// All closed [`CredentialStoreCrashRepetitionPolicy`] variants in strictly ascending `Ord` and `tag` order.
    pub const ALL: [Self; 2] = [Self::DeduplicatedBySlotId, Self::MayRepeatAfterCrash];

    /// Returns the canonical lowercase snake-case spelling of this crash-repetition policy.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::DeduplicatedBySlotId => "deduplicated_by_slot_id",
            Self::MayRepeatAfterCrash => "may_repeat_after_crash",
        }
    }

    /// Returns the distinct nonzero `u8` framing discriminant tag (`1_u8..=2_u8`).
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::DeduplicatedBySlotId => 1_u8,
            Self::MayRepeatAfterCrash => 2_u8,
        }
    }

    /// Reports whether this crash-repetition policy requires explicit stage-plan crash-repetition admission (`true` only for `MayRepeatAfterCrash`).
    #[must_use]
    pub const fn requires_plan_crash_repetition_admission(self) -> bool {
        match self {
            Self::DeduplicatedBySlotId => false,
            Self::MayRepeatAfterCrash => true,
        }
    }
}

impl CredentialStoreOperationKind {
    /// All closed [`CredentialStoreOperationKind`] variants in strictly ascending `Ord` and `tag` order.
    pub const ALL: [Self; 6] = [
        Self::StoreWrappingKey,
        Self::LoadWrappingKey,
        Self::RotateWrappingKey,
        Self::FinalizeWrappingKey,
        Self::CompensateWrappingKey,
        Self::RetireWrappingKey,
    ];

    /// Returns the canonical lowercase snake-case spelling of this operation kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::StoreWrappingKey => "store_wrapping_key",
            Self::LoadWrappingKey => "load_wrapping_key",
            Self::RotateWrappingKey => "rotate_wrapping_key",
            Self::FinalizeWrappingKey => "finalize_wrapping_key",
            Self::CompensateWrappingKey => "compensate_wrapping_key",
            Self::RetireWrappingKey => "retire_wrapping_key",
        }
    }

    /// Returns the distinct nonzero `u8` framing discriminant tag (`1_u8..=6_u8`).
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::StoreWrappingKey => 1_u8,
            Self::LoadWrappingKey => 2_u8,
            Self::RotateWrappingKey => 3_u8,
            Self::FinalizeWrappingKey => 4_u8,
            Self::CompensateWrappingKey => 5_u8,
            Self::RetireWrappingKey => 6_u8,
        }
    }

    /// Reports whether this operation mutates operating-system keystore state irreversibly (`false` only for `LoadWrappingKey`).
    #[must_use]
    pub const fn performs_irreversible_effect(self) -> bool {
        match self {
            Self::StoreWrappingKey
            | Self::RotateWrappingKey
            | Self::FinalizeWrappingKey
            | Self::CompensateWrappingKey
            | Self::RetireWrappingKey => true,
            Self::LoadWrappingKey => false,
        }
    }

    /// Returns the [`CredentialStoreFinalityMode`] governing this operation, or `None` for read-only `LoadWrappingKey`.
    #[must_use]
    pub const fn finality_mode(self) -> Option<CredentialStoreFinalityMode> {
        match self {
            Self::StoreWrappingKey | Self::RotateWrappingKey => {
                Some(CredentialStoreFinalityMode::Compensable)
            }
            Self::LoadWrappingKey => None,
            Self::FinalizeWrappingKey | Self::CompensateWrappingKey | Self::RetireWrappingKey => {
                Some(CredentialStoreFinalityMode::Resumable)
            }
        }
    }

    /// Reports whether this operation consumes a single-use wrapping-key input (`true` only for `StoreWrappingKey` and `RotateWrappingKey`).
    #[must_use]
    pub const fn consumes_single_use_wrapping_key(self) -> bool {
        match self {
            Self::StoreWrappingKey | Self::RotateWrappingKey => true,
            Self::LoadWrappingKey
            | Self::FinalizeWrappingKey
            | Self::CompensateWrappingKey
            | Self::RetireWrappingKey => false,
        }
    }

    /// Reports whether `scope_kind` is an admitted [`ExecutionIdempotencyScopeKind`] for this operation's saga lifecycle role.
    #[must_use]
    pub const fn admits_execution_scope(self, scope_kind: ExecutionIdempotencyScopeKind) -> bool {
        match (self, scope_kind) {
            (
                Self::StoreWrappingKey | Self::LoadWrappingKey | Self::RotateWrappingKey,
                ExecutionIdempotencyScopeKind::StageExecution
                | ExecutionIdempotencyScopeKind::InnerFamilyCall,
            )
            | (
                Self::FinalizeWrappingKey,
                ExecutionIdempotencyScopeKind::SagaFinalizer
                | ExecutionIdempotencyScopeKind::InnerFamilyCall,
            )
            | (
                Self::CompensateWrappingKey,
                ExecutionIdempotencyScopeKind::SagaCompensation
                | ExecutionIdempotencyScopeKind::InnerFamilyCall,
            )
            | (
                Self::RetireWrappingKey,
                ExecutionIdempotencyScopeKind::StageExecution
                | ExecutionIdempotencyScopeKind::InnerFamilyCall
                | ExecutionIdempotencyScopeKind::SagaFinalizer,
            ) => true,
            (
                Self::StoreWrappingKey | Self::LoadWrappingKey | Self::RotateWrappingKey,
                ExecutionIdempotencyScopeKind::SagaCompensation
                | ExecutionIdempotencyScopeKind::SagaFinalizer,
            )
            | (
                Self::FinalizeWrappingKey,
                ExecutionIdempotencyScopeKind::StageExecution
                | ExecutionIdempotencyScopeKind::SagaCompensation,
            )
            | (
                Self::CompensateWrappingKey,
                ExecutionIdempotencyScopeKind::StageExecution
                | ExecutionIdempotencyScopeKind::SagaFinalizer,
            )
            | (Self::RetireWrappingKey, ExecutionIdempotencyScopeKind::SagaCompensation) => false,
        }
    }

    /// Returns the [`WrappingKeySlotLifecycleState`] reached upon successful completion of this operation.
    #[must_use]
    pub const fn resulting_slot_state(self) -> WrappingKeySlotLifecycleState {
        match self {
            Self::StoreWrappingKey | Self::RotateWrappingKey => {
                WrappingKeySlotLifecycleState::Provisional
            }
            Self::LoadWrappingKey | Self::FinalizeWrappingKey => {
                WrappingKeySlotLifecycleState::Active
            }
            Self::CompensateWrappingKey => WrappingKeySlotLifecycleState::CompensatedRemoved,
            Self::RetireWrappingKey => WrappingKeySlotLifecycleState::Retired,
        }
    }

    /// Returns the durable [`OutputSlotCustodyMode`] for this operation's stage outcome.
    #[must_use]
    pub const fn output_custody_mode(self) -> OutputSlotCustodyMode {
        match self {
            Self::LoadWrappingKey => OutputSlotCustodyMode::EncryptedMultiUse,
            Self::StoreWrappingKey
            | Self::RotateWrappingKey
            | Self::FinalizeWrappingKey
            | Self::CompensateWrappingKey
            | Self::RetireWrappingKey => OutputSlotCustodyMode::PublicMultiUse,
        }
    }
}

impl CredentialStoreInputSlot {
    /// All closed [`CredentialStoreInputSlot`] variants in strictly ascending `Ord` and `tag` order.
    pub const ALL: [Self; 2] = [Self::HolderPrincipal, Self::SingleUseWrappingKey];

    /// Returns the canonical lowercase snake-case spelling of this input slot.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::HolderPrincipal => "holder_principal",
            Self::SingleUseWrappingKey => "single_use_wrapping_key",
        }
    }

    /// Returns the distinct nonzero `u8` framing discriminant tag (`1_u8..=2_u8`).
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::HolderPrincipal => 1_u8,
            Self::SingleUseWrappingKey => 2_u8,
        }
    }
}

impl CredentialStoreOutputSlot {
    /// All closed [`CredentialStoreOutputSlot`] variants in strictly ascending `Ord` and `tag` order.
    pub const ALL: [Self; 2] = [Self::SlotReceipt, Self::LoadedWrappingKey];

    /// Returns the canonical lowercase snake-case spelling of this output slot.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SlotReceipt => "slot_receipt",
            Self::LoadedWrappingKey => "loaded_wrapping_key",
        }
    }

    /// Returns the distinct nonzero `u8` framing discriminant tag (`1_u8..=2_u8`).
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::SlotReceipt => 1_u8,
            Self::LoadedWrappingKey => 2_u8,
        }
    }
}

impl CredentialStoreSlotRelation {
    /// All closed [`CredentialStoreSlotRelation`] variants in strictly ascending `Ord` and `tag` order.
    pub const ALL: [Self; 3] = [
        Self::HolderPrincipalWithinDeclaredScope,
        Self::SingleUseWrappingKeyMatchesExpectedWidth,
        Self::TransitionTargetSlotDistinctFromPriorOrReplacement,
    ];

    /// Returns the canonical lowercase snake-case spelling of this cross-slot relation.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::HolderPrincipalWithinDeclaredScope => "holder_principal_within_declared_scope",
            Self::SingleUseWrappingKeyMatchesExpectedWidth => {
                "single_use_wrapping_key_matches_expected_width"
            }
            Self::TransitionTargetSlotDistinctFromPriorOrReplacement => {
                "transition_target_slot_distinct_from_prior_or_replacement"
            }
        }
    }

    /// Returns the distinct nonzero `u8` framing discriminant tag (`1_u8..=3_u8`).
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::HolderPrincipalWithinDeclaredScope => 1_u8,
            Self::SingleUseWrappingKeyMatchesExpectedWidth => 2_u8,
            Self::TransitionTargetSlotDistinctFromPriorOrReplacement => 3_u8,
        }
    }
}

impl CredentialStoreInnerSelectionPolicy {
    /// All closed [`CredentialStoreInnerSelectionPolicy`] variants in strictly ascending `Ord` and `tag` order.
    pub const ALL: [Self; 1] = [Self::ZeroInnerFamilySelections];

    /// Returns the canonical lowercase snake-case spelling of this inner-selection policy.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ZeroInnerFamilySelections => "zero_inner_family_selections",
        }
    }

    /// Returns the distinct nonzero `u8` framing discriminant tag (`1_u8`).
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::ZeroInnerFamilySelections => 1_u8,
        }
    }
}

impl CredentialStorePostEffectRefusalCapability {
    /// All closed [`CredentialStorePostEffectRefusalCapability`] variants in strictly ascending `Ord` and `tag` order.
    pub const ALL: [Self; 2] = [
        Self::RefusalPrecedesOrAmbiguatesEffectOnly,
        Self::RefusalMayFollowProvisionalEffect,
    ];

    /// Returns the canonical lowercase snake-case spelling of this post-effect refusal capability.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::RefusalPrecedesOrAmbiguatesEffectOnly => {
                "refusal_precedes_or_ambiguates_effect_only"
            }
            Self::RefusalMayFollowProvisionalEffect => "refusal_may_follow_provisional_effect",
        }
    }

    /// Returns the distinct nonzero `u8` framing discriminant tag (`1_u8..=2_u8`).
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::RefusalPrecedesOrAmbiguatesEffectOnly => 1_u8,
            Self::RefusalMayFollowProvisionalEffect => 2_u8,
        }
    }
}
