//! Bounded path-byte ceiling, host-target form descriptor, store-root slot specification, store-root form descriptor, output-field inheritance, and output-form bundle implementations for [`super`].

use std::collections::{BTreeMap, BTreeSet};

use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use super::interface_descriptors::{
    HostTargetFormDescriptor, HostTargetSpec, OutputFieldInheritance, OutputFieldInheritanceParams,
    PlatformPathsDeclarationError, PlatformPathsOutputForms,
    PlatformPathsOutputFormsConstructorParams, PlatformPathsOutputFormsReturn,
    StoreRootFormDescriptor, StoreRootFormDescriptorParams, StoreRootPathByteLimit,
    StoreRootPathByteLimitConstructorParams, StoreRootPathByteLimitReturn, StoreRootSlotSpec,
    StoreRootSlotSpecConstructorParams, StoreRootSlotSpecReturn, UniformOutputFormsParams,
    ValidatedStoreRootSlotSpecParams,
};
use super::interface_identifiers::{
    HostArchitectureIdentifier, MAX_STORE_ROOT_PATH_BYTES, MIN_STORE_ROOT_PATH_BYTES,
    PathSyntaxKind, PlatformPathsInheritedProperty, PlatformPathsInputSlot,
    PrincipalPermissionScope, StoreRootKind, StoreRootPersistenceClass, StoreRootRelocationMode,
};

impl StoreRootPathByteLimit {
    /// Admits a path-byte ceiling within `[MIN_STORE_ROOT_PATH_BYTES, MAX_STORE_ROOT_PATH_BYTES]` fail-closed.
    pub fn try_new(
        params: StoreRootPathByteLimitConstructorParams,
    ) -> StoreRootPathByteLimitReturn {
        if params.max_path_bytes < MIN_STORE_ROOT_PATH_BYTES
            || params.max_path_bytes > MAX_STORE_ROOT_PATH_BYTES
        {
            return Err(PlatformPathsDeclarationError::PathBytesOutOfBounds {
                max_path_bytes: params.max_path_bytes,
                min_allowed: MIN_STORE_ROOT_PATH_BYTES,
                max_allowed: MAX_STORE_ROOT_PATH_BYTES,
            });
        }
        Ok(Self {
            max_path_bytes: params.max_path_bytes,
        })
    }

    /// Constructs the declared minimum store-root path-byte ceiling (`MIN_STORE_ROOT_PATH_BYTES`) infallibly.
    #[must_use]
    pub const fn min_limit() -> Self {
        Self {
            max_path_bytes: MIN_STORE_ROOT_PATH_BYTES,
        }
    }

    /// Constructs the declared maximum store-root path-byte ceiling (`MAX_STORE_ROOT_PATH_BYTES`) infallibly.
    #[must_use]
    pub const fn max_limit() -> Self {
        Self {
            max_path_bytes: MAX_STORE_ROOT_PATH_BYTES,
        }
    }

    /// Returns the admitted path-byte ceiling as a `u16`.
    #[must_use]
    pub const fn as_u16(self) -> u16 {
        self.max_path_bytes
    }
}

impl HostTargetFormDescriptor {
    /// Returns the closed [`PathSyntaxKind`] selected by this host-target descriptor variant.
    #[must_use]
    pub const fn path_syntax(self) -> PathSyntaxKind {
        match self {
            Self::PosixAbsolute(_) => PathSyntaxKind::PosixAbsolute,
            Self::WindowsAbsolute(_) => PathSyntaxKind::WindowsAbsolute,
        }
    }

    /// Returns the carried [`HostArchitectureIdentifier`].
    #[must_use]
    pub const fn architecture(self) -> HostArchitectureIdentifier {
        self.spec().architecture
    }

    /// Returns the carried [`PrincipalPermissionScope`].
    #[must_use]
    pub const fn permission_scope(self) -> PrincipalPermissionScope {
        self.spec().permission_scope
    }

    /// Returns the inner [`HostTargetSpec`] without matching over family members.
    #[must_use]
    pub const fn spec(self) -> HostTargetSpec {
        match self {
            Self::PosixAbsolute(spec) | Self::WindowsAbsolute(spec) => spec,
        }
    }
}

impl StoreRootSlotSpec {
    /// Validates `params.max_path_bytes` through [`StoreRootPathByteLimit::try_new`] and constructs a [`StoreRootSlotSpec`].
    pub fn try_new(params: StoreRootSlotSpecConstructorParams) -> StoreRootSlotSpecReturn {
        let path_byte_limit =
            StoreRootPathByteLimit::try_new(StoreRootPathByteLimitConstructorParams {
                max_path_bytes: params.max_path_bytes,
            })?;
        Ok(Self::from_validated(ValidatedStoreRootSlotSpecParams {
            path_syntax: params.path_syntax,
            permission_scope: params.permission_scope,
            path_byte_limit,
        }))
    }

    /// Constructs a [`StoreRootSlotSpec`] directly from pre-validated parameters with zero runtime checks.
    #[must_use]
    pub const fn from_validated(params: ValidatedStoreRootSlotSpecParams) -> Self {
        Self {
            path_syntax: params.path_syntax,
            permission_scope: params.permission_scope,
            path_byte_limit: params.path_byte_limit,
        }
    }

    /// Returns the admitted [`PathSyntaxKind`].
    #[must_use]
    pub const fn path_syntax(self) -> PathSyntaxKind {
        self.path_syntax
    }

    /// Returns the admitted [`PrincipalPermissionScope`].
    #[must_use]
    pub const fn permission_scope(self) -> PrincipalPermissionScope {
        self.permission_scope
    }

    /// Returns the validated [`StoreRootPathByteLimit`].
    #[must_use]
    pub const fn path_byte_limit(self) -> StoreRootPathByteLimit {
        self.path_byte_limit
    }

    /// Returns the validated path-byte ceiling as a `u16`.
    #[must_use]
    pub const fn max_path_bytes(self) -> u16 {
        self.path_byte_limit.as_u16()
    }
}

impl StoreRootFormDescriptor {
    /// Constructs the closed [`StoreRootFormDescriptor`] variant matching `params.store_root_kind`.
    #[must_use]
    pub const fn for_kind(params: StoreRootFormDescriptorParams) -> Self {
        match params.store_root_kind {
            StoreRootKind::Config => Self::Config(params.spec),
            StoreRootKind::PlaintextCas => Self::PlaintextCas(params.spec),
            StoreRootKind::CiphertextStore => Self::CiphertextStore(params.spec),
            StoreRootKind::JobStore => Self::JobStore(params.spec),
            StoreRootKind::LogsAndMetrics => Self::LogsAndMetrics(params.spec),
            StoreRootKind::Temporary => Self::Temporary(params.spec),
        }
    }

    /// Returns the [`StoreRootKind`] represented by this variant.
    #[must_use]
    pub const fn store_root_kind(self) -> StoreRootKind {
        match self {
            Self::Config(_) => StoreRootKind::Config,
            Self::PlaintextCas(_) => StoreRootKind::PlaintextCas,
            Self::CiphertextStore(_) => StoreRootKind::CiphertextStore,
            Self::JobStore(_) => StoreRootKind::JobStore,
            Self::LogsAndMetrics(_) => StoreRootKind::LogsAndMetrics,
            Self::Temporary(_) => StoreRootKind::Temporary,
        }
    }

    /// Returns the carried [`StoreRootSlotSpec`].
    #[must_use]
    pub const fn slot_spec(self) -> StoreRootSlotSpec {
        match self {
            Self::Config(spec)
            | Self::PlaintextCas(spec)
            | Self::CiphertextStore(spec)
            | Self::JobStore(spec)
            | Self::LogsAndMetrics(spec)
            | Self::Temporary(spec) => spec,
        }
    }

    /// Returns the carried [`PathSyntaxKind`].
    #[must_use]
    pub const fn path_syntax(self) -> PathSyntaxKind {
        self.slot_spec().path_syntax()
    }

    /// Returns the carried [`PrincipalPermissionScope`].
    #[must_use]
    pub const fn permission_scope(self) -> PrincipalPermissionScope {
        self.slot_spec().permission_scope()
    }

    /// Returns the deterministic [`StoreRootPersistenceClass`] for this store root.
    #[must_use]
    pub const fn persistence_class(self) -> StoreRootPersistenceClass {
        self.store_root_kind().persistence_class()
    }

    /// Returns the deterministic [`StoreRootRelocationMode`] for this store root.
    #[must_use]
    pub const fn relocation_mode(self) -> StoreRootRelocationMode {
        self.store_root_kind().relocation_mode()
    }

    /// Returns the carried validated [`StoreRootPathByteLimit`].
    #[must_use]
    pub const fn path_byte_limit(self) -> StoreRootPathByteLimit {
        self.slot_spec().path_byte_limit()
    }

    /// Returns the carried path-byte ceiling as a `u16`.
    #[must_use]
    pub const fn max_path_bytes(self) -> u16 {
        self.slot_spec().max_path_bytes()
    }
}

impl OutputFieldInheritance {
    /// Constructs an [`OutputFieldInheritance`] whose `source_input_slot` follows deterministically from `params.inherited_property.source_input_slot()`.
    #[must_use]
    pub const fn for_property(params: OutputFieldInheritanceParams) -> Self {
        Self {
            output_slot: params.output_slot,
            inherited_property: params.inherited_property,
            source_input_slot: params.inherited_property.source_input_slot(),
        }
    }

    /// Returns the complete canonical `18`-element [`BTreeSet`] covering every `(StoreRootKind, PlatformPathsInheritedProperty)` pairing.
    #[must_use]
    pub fn all_store_root_inheritances() -> BTreeSet<Self> {
        let mut inheritances = BTreeSet::new();
        for output_slot in StoreRootKind::ALL {
            for inherited_property in PlatformPathsInheritedProperty::ALL {
                inheritances.insert(Self::for_property(OutputFieldInheritanceParams {
                    output_slot,
                    inherited_property,
                }));
            }
        }
        inheritances
    }

    /// Returns the output [`StoreRootKind`] slot.
    #[must_use]
    pub const fn output_slot(self) -> StoreRootKind {
        self.output_slot
    }

    /// Returns the inherited [`PlatformPathsInheritedProperty`].
    #[must_use]
    pub const fn inherited_property(self) -> PlatformPathsInheritedProperty {
        self.inherited_property
    }

    /// Returns the owning [`PlatformPathsInputSlot`] from which `inherited_property` is inherited.
    #[must_use]
    pub const fn source_input_slot(self) -> PlatformPathsInputSlot {
        self.source_input_slot
    }
}

impl PlatformPathsOutputForms {
    /// Constructs a validated [`PlatformPathsOutputForms`] covering all six `ST-02` store roots with one uniform [`StoreRootSlotSpec`] and complete `18`-entry inheritance.
    #[must_use]
    pub fn from_uniform_slot_spec(params: UniformOutputFormsParams) -> Self {
        let store_roots = StoreRootKind::ALL
            .into_iter()
            .map(|store_root_kind| {
                (
                    store_root_kind,
                    StoreRootFormDescriptor::for_kind(StoreRootFormDescriptorParams {
                        store_root_kind,
                        spec: params.slot_spec,
                    }),
                )
            })
            .collect();
        Self {
            holder_principal: params.holder_principal,
            slot_spec: params.slot_spec,
            store_roots,
            inheritance: OutputFieldInheritance::all_store_root_inheritances(),
        }
    }

    /// Validates completeness, kind matching, slot-spec uniformity, and complete inheritance across all six `ST-02` store roots fail-closed.
    pub fn try_new(
        params: PlatformPathsOutputFormsConstructorParams,
    ) -> PlatformPathsOutputFormsReturn {
        for slot in StoreRootKind::ALL {
            if !params.store_roots.contains_key(&slot) {
                return Err(PlatformPathsDeclarationError::MissingStoreRootDescriptor {
                    missing_root: slot,
                });
            }
        }
        for slot in StoreRootKind::ALL {
            let Some(descriptor) = params.store_roots.get(&slot) else {
                return Err(PlatformPathsDeclarationError::MissingStoreRootDescriptor {
                    missing_root: slot,
                });
            };
            let actual_kind = descriptor.store_root_kind();
            if actual_kind != slot {
                return Err(
                    PlatformPathsDeclarationError::StoreRootDescriptorKindMismatch {
                        slot,
                        actual_kind,
                    },
                );
            }
        }
        let Some(config_descriptor) = params.store_roots.get(&StoreRootKind::Config) else {
            return Err(PlatformPathsDeclarationError::MissingStoreRootDescriptor {
                missing_root: StoreRootKind::Config,
            });
        };
        let uniform_slot_spec = config_descriptor.slot_spec();
        for slot in StoreRootKind::ALL {
            let Some(descriptor) = params.store_roots.get(&slot) else {
                return Err(PlatformPathsDeclarationError::MissingStoreRootDescriptor {
                    missing_root: slot,
                });
            };
            if descriptor.slot_spec() != uniform_slot_spec {
                return Err(PlatformPathsDeclarationError::InconsistentStoreRootSlotSpec { slot });
            }
        }
        if params.inheritance != OutputFieldInheritance::all_store_root_inheritances() {
            return Err(PlatformPathsDeclarationError::IncompleteOutputFieldInheritance);
        }
        Ok(Self {
            holder_principal: params.holder_principal,
            slot_spec: uniform_slot_spec,
            store_roots: params.store_roots,
            inheritance: params.inheritance,
        })
    }

    /// Returns the admitted holder [`PrincipalIdFormDescriptor`].
    #[must_use]
    pub const fn holder_principal(&self) -> PrincipalIdFormDescriptor {
        self.holder_principal
    }

    /// Returns the uniform [`StoreRootSlotSpec`] shared across all six `ST-02` store roots.
    #[must_use]
    pub const fn slot_spec(&self) -> StoreRootSlotSpec {
        self.slot_spec
    }

    /// Returns the complete validated map of all six `ST-02` store-root descriptors.
    #[must_use]
    pub const fn store_roots(&self) -> &BTreeMap<StoreRootKind, StoreRootFormDescriptor> {
        &self.store_roots
    }

    /// Returns the [`StoreRootFormDescriptor`] for `kind` infallibly via [`StoreRootFormDescriptor::for_kind`].
    #[must_use]
    pub const fn store_root(&self, kind: StoreRootKind) -> StoreRootFormDescriptor {
        StoreRootFormDescriptor::for_kind(StoreRootFormDescriptorParams {
            store_root_kind: kind,
            spec: self.slot_spec,
        })
    }

    /// Returns the complete validated `18`-element output-field inheritance set.
    #[must_use]
    pub const fn inheritance(&self) -> &BTreeSet<OutputFieldInheritance> {
        &self.inheritance
    }
}
