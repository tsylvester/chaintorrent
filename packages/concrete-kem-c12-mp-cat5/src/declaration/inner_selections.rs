//! Implementation of [`super::C12MpCat5InnerSelections`] construction, read-only getters, and holder-scoped entropy form constructors.

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use entropy_port::declaration::{
    EntropyDeclarationError, EntropyDrawBounds, EntropyDrawFormDescriptor, EntropyHandleScope,
    EntropyIdentifier, EntropyRequestFormDescriptor,
};
use hashing_port::declaration::{
    HashingByteInputRole, HashingCustomizationMode, HashingIdentifier, HashingOperationKind,
    HashingSecurityTier,
};
use kdf_port::declaration::{
    KdfCrossSlotRelation, KdfDomainProfile, KdfIdentifier, KdfOperationMode,
    KdfOutputWidthDescriptor,
};

use super::interface::{
    C12_MP_CAT5_HASHING_CUSTOMIZATION_MODE, C12_MP_CAT5_HASHING_INPUT_ROLE,
    C12_MP_CAT5_HASHING_OPERATIONS, C12_MP_CAT5_HASHING_SECURITY_TIER,
    C12_MP_CAT5_INNER_HASHING_MEMBER, C12_MP_CAT5_INNER_KDF_MEMBER,
    C12_MP_CAT5_KDF_CROSS_SLOT_RELATION, C12_MP_CAT5_KDF_ENCAPS_PROFILE,
    C12_MP_CAT5_KDF_ENCAPS_WIDTH, C12_MP_CAT5_KDF_OPERATION_MODE,
    C12_MP_CAT5_MAX_ENTROPY_DRAW_BYTES, C12_MP_CAT5_MIN_ENTROPY_DRAW_BYTES,
    C12_MP_CAT5_MIN_HASHING_XOF_CEILING_BYTES, C12MpCat5DeclarationError,
    C12MpCat5EntropyDrawFormReturn, C12MpCat5EntropyRequestFormReturn, C12MpCat5InnerFamily,
    C12MpCat5InnerSelections, C12MpCat5InnerSelectionsConstructReturn,
    C12MpCat5InnerSelectionsConstructorParams,
};

impl C12MpCat5InnerSelections {
    /// Validates and seals the canonical Category 5 `C12-MP` inner collaborator selections (`{ Entropy, Hashing, Kdf }`, `Os` `32..=512`, `CtMerkle` Category 5 `131_072`-byte XOF floor, and `Kmac256` `KemEncapsulatedKey` `Bits512`, `CR-08`).
    pub fn try_new(
        params: C12MpCat5InnerSelectionsConstructorParams,
    ) -> C12MpCat5InnerSelectionsConstructReturn {
        let expected_families = BTreeSet::from(C12MpCat5InnerFamily::ALL);
        if params.declared_families != expected_families {
            return Err(C12MpCat5DeclarationError::InnerFamiliesSetMismatch {
                expected: expected_families,
                actual: params.declared_families,
            });
        }

        match params.entropy_member {
            EntropyIdentifier::Os => (),
        }

        let min_draw_bytes = params.entropy_draw_bounds.min_draw_byte_length();
        let max_draw_bytes = params.entropy_draw_bounds.max_draw_byte_length();
        if (min_draw_bytes, max_draw_bytes)
            != (
                C12_MP_CAT5_MIN_ENTROPY_DRAW_BYTES,
                C12_MP_CAT5_MAX_ENTROPY_DRAW_BYTES,
            )
        {
            return Err(C12MpCat5DeclarationError::InvalidEntropyDrawInterval {
                min_draw_bytes,
                max_draw_bytes,
            });
        }

        let actual_scope_bounds = params.entropy_handle_scope.allowed_draw_bounds();
        if actual_scope_bounds != params.entropy_draw_bounds {
            return Err(C12MpCat5DeclarationError::EntropyHandleScopeDisagreement {
                expected_bounds: params.entropy_draw_bounds,
                actual_bounds: actual_scope_bounds,
            });
        }

        if params.hashing_member != C12_MP_CAT5_INNER_HASHING_MEMBER {
            return Err(C12MpCat5DeclarationError::UnexpectedHashingMember {
                expected: C12_MP_CAT5_INNER_HASHING_MEMBER,
                actual: params.hashing_member,
            });
        }
        if params.hashing_security_tier != C12_MP_CAT5_HASHING_SECURITY_TIER {
            return Err(C12MpCat5DeclarationError::InsufficientHashingSecurityTier {
                expected: C12_MP_CAT5_HASHING_SECURITY_TIER,
                actual: params.hashing_security_tier,
            });
        }
        if params.hashing_customization_mode != C12_MP_CAT5_HASHING_CUSTOMIZATION_MODE {
            return Err(C12MpCat5DeclarationError::UnsupportedHashingCustomization {
                required_mode: C12_MP_CAT5_HASHING_CUSTOMIZATION_MODE,
            });
        }
        if params.hashing_byte_input_role != C12_MP_CAT5_HASHING_INPUT_ROLE {
            return Err(C12MpCat5DeclarationError::UnsupportedHashingInputRole {
                required_role: C12_MP_CAT5_HASHING_INPUT_ROLE,
            });
        }
        let expected_hashing_operations = BTreeSet::from(C12_MP_CAT5_HASHING_OPERATIONS);
        if params.hashing_operations != expected_hashing_operations {
            return Err(C12MpCat5DeclarationError::HashingOperationsSetMismatch {
                expected: expected_hashing_operations,
                actual: params.hashing_operations,
            });
        }
        if params.min_hashing_xof_ceiling_bytes != C12_MP_CAT5_MIN_HASHING_XOF_CEILING_BYTES {
            return Err(C12MpCat5DeclarationError::InvalidHashingXofCeilingFloor {
                expected_min_bytes: C12_MP_CAT5_MIN_HASHING_XOF_CEILING_BYTES,
                actual_min_bytes: params.min_hashing_xof_ceiling_bytes,
            });
        }

        if params.kdf_member != C12_MP_CAT5_INNER_KDF_MEMBER {
            return Err(C12MpCat5DeclarationError::UnexpectedKdfMember {
                expected: C12_MP_CAT5_INNER_KDF_MEMBER,
                actual: params.kdf_member,
            });
        }
        if params.kdf_operation_mode != C12_MP_CAT5_KDF_OPERATION_MODE {
            return Err(C12MpCat5DeclarationError::UnsupportedKdfOperationMode {
                required_mode: C12_MP_CAT5_KDF_OPERATION_MODE,
            });
        }
        if params.kdf_domain_profile != C12_MP_CAT5_KDF_ENCAPS_PROFILE {
            return Err(C12MpCat5DeclarationError::UnsupportedKdfDomainProfile {
                required_profile: C12_MP_CAT5_KDF_ENCAPS_PROFILE,
            });
        }
        if params.kdf_output_width != C12_MP_CAT5_KDF_ENCAPS_WIDTH {
            return Err(C12MpCat5DeclarationError::InvalidKdfOutputWidth {
                expected_width: C12_MP_CAT5_KDF_ENCAPS_WIDTH,
                actual_width: params.kdf_output_width,
            });
        }
        if params.kdf_cross_slot_relation != C12_MP_CAT5_KDF_CROSS_SLOT_RELATION {
            return Err(C12MpCat5DeclarationError::MissingKdfCrossSlotRelation {
                required_relation: C12_MP_CAT5_KDF_CROSS_SLOT_RELATION,
            });
        }

        Ok(Self {
            declared_families: params.declared_families,
            entropy_member: params.entropy_member,
            entropy_draw_bounds: params.entropy_draw_bounds,
            entropy_handle_scope: params.entropy_handle_scope,
            hashing_member: params.hashing_member,
            hashing_security_tier: params.hashing_security_tier,
            hashing_customization_mode: params.hashing_customization_mode,
            hashing_byte_input_role: params.hashing_byte_input_role,
            hashing_operations: params.hashing_operations,
            min_hashing_xof_ceiling_bytes: params.min_hashing_xof_ceiling_bytes,
            kdf_member: params.kdf_member,
            kdf_operation_mode: params.kdf_operation_mode,
            kdf_domain_profile: params.kdf_domain_profile,
            kdf_output_width: params.kdf_output_width,
            kdf_cross_slot_relation: params.kdf_cross_slot_relation,
        })
    }

    /// Borrows the validated closed set of declared inner collaborator families (`{ Entropy, Hashing, Kdf }`).
    #[must_use]
    pub const fn declared_families(&self) -> &BTreeSet<C12MpCat5InnerFamily> {
        &self.declared_families
    }

    /// Returns the validated inner `entropy-port` member identifier (`EntropyIdentifier::Os`).
    #[must_use]
    pub const fn entropy_member(&self) -> EntropyIdentifier {
        self.entropy_member
    }

    /// Returns the validated narrowed `32..=512`-byte entropy draw-width interval.
    #[must_use]
    pub const fn entropy_draw_bounds(&self) -> EntropyDrawBounds {
        self.entropy_draw_bounds
    }

    /// Returns the validated least-authority holder `EntropyHandleScope` (`32..=512` bytes).
    #[must_use]
    pub const fn entropy_handle_scope(&self) -> EntropyHandleScope {
        self.entropy_handle_scope
    }

    /// Returns the validated inner `hashing-port` member identifier (`HashingIdentifier::CtMerkle`).
    #[must_use]
    pub const fn hashing_member(&self) -> HashingIdentifier {
        self.hashing_member
    }

    /// Returns the validated inner `hashing-port` security tier (`HashingSecurityTier::PostQuantumCategory5`).
    #[must_use]
    pub const fn hashing_security_tier(&self) -> HashingSecurityTier {
        self.hashing_security_tier
    }

    /// Returns the validated inner `hashing-port` domain-customization mode (`HashingCustomizationMode::DomainSeparated`).
    #[must_use]
    pub const fn hashing_customization_mode(&self) -> HashingCustomizationMode {
        self.hashing_customization_mode
    }

    /// Returns the validated inner `hashing-port` byte-input role (`HashingByteInputRole::DomainMessage`).
    #[must_use]
    pub const fn hashing_byte_input_role(&self) -> HashingByteInputRole {
        self.hashing_byte_input_role
    }

    /// Borrows the validated closed set of inner `hashing-port` operations (`{ DigestBytes64, ExpandXof }`).
    #[must_use]
    pub const fn hashing_operations(&self) -> &BTreeSet<HashingOperationKind> {
        &self.hashing_operations
    }

    /// Returns the validated minimum `131_072`-byte public and secret XOF output ceiling floor.
    #[must_use]
    pub const fn min_hashing_xof_ceiling_bytes(&self) -> usize {
        self.min_hashing_xof_ceiling_bytes
    }

    /// Returns the validated inner `kdf-port` member identifier (`KdfIdentifier::Kmac256`).
    #[must_use]
    pub const fn kdf_member(&self) -> KdfIdentifier {
        self.kdf_member
    }

    /// Returns the validated inner `kdf-port` invocation mode (`KdfOperationMode::DomainSeparatedDerivation`).
    #[must_use]
    pub const fn kdf_operation_mode(&self) -> KdfOperationMode {
        self.kdf_operation_mode
    }

    /// Returns the validated inner `kdf-port` domain profile (`KdfDomainProfile::KemEncapsulatedKey`).
    #[must_use]
    pub const fn kdf_domain_profile(&self) -> KdfDomainProfile {
        self.kdf_domain_profile
    }

    /// Returns the validated `512`-bit inner `kdf-port` output-width descriptor (`KdfOutputWidthDescriptor::Bits512`).
    #[must_use]
    pub const fn kdf_output_width(&self) -> KdfOutputWidthDescriptor {
        self.kdf_output_width
    }

    /// Returns the validated inner `kdf-port` cross-slot relation (`KdfCrossSlotRelation::KemEncapsulatedLatticeWidthAndForm`).
    #[must_use]
    pub const fn kdf_cross_slot_relation(&self) -> KdfCrossSlotRelation {
        self.kdf_cross_slot_relation
    }

    /// Constructs the expected [`EntropyRequestFormDescriptor`] for `draw_byte_length` when admitted by `self.entropy_handle_scope()`.
    pub fn expected_entropy_request_form(
        &self,
        draw_byte_length: usize,
    ) -> C12MpCat5EntropyRequestFormReturn {
        if !self
            .entropy_handle_scope
            .admits_draw_byte_length(draw_byte_length)
        {
            return Err(C12MpCat5DeclarationError::EntropyDrawWidthOutOfScope {
                requested_draw_bytes: draw_byte_length,
                allowed_bounds: self.entropy_draw_bounds,
            });
        }
        Ok(EntropyRequestFormDescriptor::FreshDraw { draw_byte_length })
    }

    /// Constructs the expected [`EntropyDrawFormDescriptor`] for `draw_byte_length` when admitted by `self.entropy_handle_scope()`, verifying `SecretMaterialKind::EntropyDraw` under `SecretCustodyClass::MemoryOnly`.
    pub fn expected_entropy_draw_form(
        &self,
        draw_byte_length: usize,
    ) -> C12MpCat5EntropyDrawFormReturn {
        if !self
            .entropy_handle_scope
            .admits_draw_byte_length(draw_byte_length)
        {
            return Err(C12MpCat5DeclarationError::EntropyDrawWidthOutOfScope {
                requested_draw_bytes: draw_byte_length,
                allowed_bounds: self.entropy_draw_bounds,
            });
        }
        let draw_form = EntropyDrawFormDescriptor::SecretRandomBytes { draw_byte_length };
        let actual_kind = draw_form.secret_form_descriptor().material_kind();
        if actual_kind != SecretMaterialKind::EntropyDraw
            || draw_form.custody_class() != SecretCustodyClass::MemoryOnly
        {
            return Err(C12MpCat5DeclarationError::EntropyDeclaration(
                EntropyDeclarationError::UnexpectedSecretMaterialKind { actual_kind },
            ));
        }
        Ok(draw_form)
    }
}
