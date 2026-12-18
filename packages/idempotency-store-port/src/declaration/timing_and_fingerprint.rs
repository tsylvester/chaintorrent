//! Holder-scoped namespace, lease/retention timing bound and deadline, and input-fingerprint slot/record implementations for [`super`].

use std::fmt::{Display, Formatter};

use boundary_wrappers::idempotency_primitives::{
    InputFingerprint, MAX_FINGERPRINT_PUBLIC_INPUT_BYTE_LENGTH, MIN_ISSUED_AT_UNIX_MILLIS,
};
use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, KeyedDigest, MAX_SECRET_BYTE_LENGTH, MIN_SECRET_BYTE_LENGTH,
};
use boundary_wrappers::single_use_wrapper::{
    MAX_SINGLE_USE_BYTE_LENGTH, MIN_SINGLE_USE_BYTE_LENGTH,
};

use super::interface::{
    FingerprintSlotFormValidationReturn, IdempotencyNamespace,
    IdempotencyNamespaceConstructorParams, IdempotencyNamespaceReturn,
    IdempotencyStoreDeclarationError, InputFingerprintRecord,
    InputFingerprintRecordConstructorParams, InputFingerprintRecordReturn, InputFingerprintSlot,
    InputFingerprintSlotConstructorParams, InputFingerprintSlotForm, InputFingerprintSlotReturn,
    LeaseDurationBounds, LeaseDurationBoundsConstructorParams, LeaseDurationBoundsReturn,
    MAX_INPUT_FINGERPRINT_SLOTS, MAX_LEASE_DURATION_MILLIS, MAX_NAMESPACE_BYTE_LENGTH,
    MAX_RETENTION_DURATION_MILLIS, MIN_LEASE_DURATION_MILLIS, MIN_NAMESPACE_BYTE_LENGTH,
    MIN_RETENTION_DURATION_MILLIS, RetentionAndLeasePolicy,
    RetentionAndLeasePolicyConstructorParams, RetentionAndLeasePolicyReturn, RetentionBounds,
    RetentionBoundsConstructorParams, RetentionBoundsReturn, SingleSlotInputFingerprintParams,
    TimestampDeadlineReturn,
};

const fn is_namespace_edge_byte(byte: u8) -> bool {
    byte.is_ascii_lowercase() || byte.is_ascii_digit()
}

const fn is_namespace_interior_byte(byte: u8) -> bool {
    is_namespace_edge_byte(byte) || matches!(byte, b'_' | b'.' | b'-')
}

impl IdempotencyNamespace {
    /// Validates length (`1..=128`), canonical `[a-z0-9_.-]` bytes, `[a-z0-9]` edges, and zero `".."` segments.
    pub fn try_new(params: IdempotencyNamespaceConstructorParams) -> IdempotencyNamespaceReturn {
        let actual_bytes = params.namespace.len();
        if !(MIN_NAMESPACE_BYTE_LENGTH..=MAX_NAMESPACE_BYTE_LENGTH).contains(&actual_bytes) {
            return Err(
                IdempotencyStoreDeclarationError::NamespaceLengthOutOfBounds {
                    min_bytes: MIN_NAMESPACE_BYTE_LENGTH,
                    max_bytes: MAX_NAMESPACE_BYTE_LENGTH,
                    actual_bytes,
                },
            );
        }
        let bytes = params.namespace.as_bytes();
        let valid_edges = bytes.first().copied().is_some_and(is_namespace_edge_byte)
            && bytes.last().copied().is_some_and(is_namespace_edge_byte);
        let valid_chars = bytes.iter().copied().all(is_namespace_interior_byte);
        if !valid_edges || !valid_chars || params.namespace.contains("..") {
            return Err(IdempotencyStoreDeclarationError::InvalidNamespaceSyntax);
        }
        Ok(Self {
            namespace: params.namespace,
        })
    }

    /// Borrows the validated canonical holder-scoped namespace string in place.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.namespace
    }
}

impl Display for IdempotencyNamespace {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.namespace)
    }
}

impl LeaseDurationBounds {
    /// Validates `MIN_LEASE_DURATION_MILLIS <= min_millis <= max_millis <= MAX_LEASE_DURATION_MILLIS`.
    pub const fn try_new(
        params: LeaseDurationBoundsConstructorParams,
    ) -> LeaseDurationBoundsReturn {
        if params.min_millis < MIN_LEASE_DURATION_MILLIS
            || params.max_millis > MAX_LEASE_DURATION_MILLIS
            || params.min_millis > params.max_millis
        {
            return Err(IdempotencyStoreDeclarationError::LeaseBoundsInvalid {
                min_millis: params.min_millis,
                max_millis: params.max_millis,
            });
        }
        Ok(Self {
            min_millis: params.min_millis,
            max_millis: params.max_millis,
        })
    }

    /// Returns the inclusive minimum lease duration in Unix milliseconds.
    #[must_use]
    pub const fn min_millis(self) -> u64 {
        self.min_millis
    }

    /// Returns the inclusive maximum lease duration in Unix milliseconds.
    #[must_use]
    pub const fn max_millis(self) -> u64 {
        self.max_millis
    }

    /// Evaluates whether `lease_duration_millis` lies within `[self.min_millis, self.max_millis]`.
    #[must_use]
    pub const fn admits(self, lease_duration_millis: u64) -> bool {
        self.min_millis <= lease_duration_millis && lease_duration_millis <= self.max_millis
    }
}

impl RetentionBounds {
    /// Validates `MIN_RETENTION_DURATION_MILLIS <= min_millis <= max_millis <= MAX_RETENTION_DURATION_MILLIS`.
    pub const fn try_new(params: RetentionBoundsConstructorParams) -> RetentionBoundsReturn {
        if params.min_millis < MIN_RETENTION_DURATION_MILLIS
            || params.max_millis > MAX_RETENTION_DURATION_MILLIS
            || params.min_millis > params.max_millis
        {
            return Err(IdempotencyStoreDeclarationError::RetentionBoundsInvalid {
                min_millis: params.min_millis,
                max_millis: params.max_millis,
            });
        }
        Ok(Self {
            min_millis: params.min_millis,
            max_millis: params.max_millis,
        })
    }

    /// Returns the inclusive minimum retention duration in Unix milliseconds.
    #[must_use]
    pub const fn min_millis(self) -> u64 {
        self.min_millis
    }

    /// Returns the inclusive maximum retention duration in Unix milliseconds.
    #[must_use]
    pub const fn max_millis(self) -> u64 {
        self.max_millis
    }

    /// Evaluates whether `retention_duration_millis` lies within `[self.min_millis, self.max_millis]`.
    #[must_use]
    pub const fn admits(self, retention_duration_millis: u64) -> bool {
        self.min_millis <= retention_duration_millis && retention_duration_millis <= self.max_millis
    }
}

const fn compute_checked_deadline(
    base_unix_millis: u64,
    duration_millis: u64,
) -> TimestampDeadlineReturn {
    if base_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
        return Err(IdempotencyStoreDeclarationError::ZeroGrantOrSettlementTimestamp);
    }
    match base_unix_millis.checked_add(duration_millis) {
        Some(deadline_unix_millis) => Ok(deadline_unix_millis),
        None => Err(
            IdempotencyStoreDeclarationError::TimestampDeadlineOverflow {
                base_unix_millis,
                duration_millis,
            },
        ),
    }
}

impl RetentionAndLeasePolicy {
    /// Validates global lease and retention bounds and `retention_duration_millis >= lease_duration_millis`.
    pub const fn try_new(
        params: RetentionAndLeasePolicyConstructorParams,
    ) -> RetentionAndLeasePolicyReturn {
        let global_lease = LeaseDurationBounds {
            min_millis: MIN_LEASE_DURATION_MILLIS,
            max_millis: MAX_LEASE_DURATION_MILLIS,
        };
        let global_retention = RetentionBounds {
            min_millis: MIN_RETENTION_DURATION_MILLIS,
            max_millis: MAX_RETENTION_DURATION_MILLIS,
        };
        if !global_lease.admits(params.lease_duration_millis) {
            return Err(IdempotencyStoreDeclarationError::LeaseDurationOutOfBounds {
                min_millis: MIN_LEASE_DURATION_MILLIS,
                max_millis: MAX_LEASE_DURATION_MILLIS,
                actual_millis: params.lease_duration_millis,
            });
        }
        if !global_retention.admits(params.retention_duration_millis) {
            return Err(
                IdempotencyStoreDeclarationError::RetentionDurationOutOfBounds {
                    min_millis: MIN_RETENTION_DURATION_MILLIS,
                    max_millis: MAX_RETENTION_DURATION_MILLIS,
                    actual_millis: params.retention_duration_millis,
                },
            );
        }
        if params.retention_duration_millis < params.lease_duration_millis {
            return Err(
                IdempotencyStoreDeclarationError::RetentionShorterThanLease {
                    lease_duration_millis: params.lease_duration_millis,
                    retention_duration_millis: params.retention_duration_millis,
                },
            );
        }
        Ok(Self {
            lease_duration_millis: params.lease_duration_millis,
            retention_duration_millis: params.retention_duration_millis,
        })
    }

    /// Returns the configured in-flight lease duration in Unix milliseconds.
    #[must_use]
    pub const fn lease_duration_millis(self) -> u64 {
        self.lease_duration_millis
    }

    /// Returns the configured settled-outcome retention duration in Unix milliseconds.
    #[must_use]
    pub const fn retention_duration_millis(self) -> u64 {
        self.retention_duration_millis
    }

    /// Validates this timing policy against a member's declared `lease_bounds` and `retention_bounds`.
    pub const fn validate_against_bounds(
        self,
        lease_bounds: LeaseDurationBounds,
        retention_bounds: RetentionBounds,
    ) -> RetentionAndLeasePolicyReturn {
        if !lease_bounds.admits(self.lease_duration_millis) {
            return Err(IdempotencyStoreDeclarationError::LeaseDurationOutOfBounds {
                min_millis: lease_bounds.min_millis(),
                max_millis: lease_bounds.max_millis(),
                actual_millis: self.lease_duration_millis,
            });
        }
        if !retention_bounds.admits(self.retention_duration_millis) {
            return Err(
                IdempotencyStoreDeclarationError::RetentionDurationOutOfBounds {
                    min_millis: retention_bounds.min_millis(),
                    max_millis: retention_bounds.max_millis(),
                    actual_millis: self.retention_duration_millis,
                },
            );
        }
        if self.retention_duration_millis < self.lease_duration_millis {
            return Err(
                IdempotencyStoreDeclarationError::RetentionShorterThanLease {
                    lease_duration_millis: self.lease_duration_millis,
                    retention_duration_millis: self.retention_duration_millis,
                },
            );
        }
        Ok(self)
    }

    /// Computes the lease expiry deadline from `granted_at_unix_millis` via `u64::checked_add`.
    pub const fn lease_expires_at_unix_millis(
        self,
        granted_at_unix_millis: u64,
    ) -> TimestampDeadlineReturn {
        compute_checked_deadline(granted_at_unix_millis, self.lease_duration_millis)
    }

    /// Computes the retention expiry deadline from `settled_at_unix_millis` via `u64::checked_add`.
    pub const fn retention_expires_at_unix_millis(
        self,
        settled_at_unix_millis: u64,
    ) -> TimestampDeadlineReturn {
        compute_checked_deadline(settled_at_unix_millis, self.retention_duration_millis)
    }
}

impl InputFingerprintSlotForm {
    /// Validates public, secret-wrapper, or single-use-wrapper byte-length bounds.
    pub const fn validate_bounds(self) -> FingerprintSlotFormValidationReturn {
        match self {
            Self::PublicProductEncoding {
                declared_max_encoded_bytes,
            } => {
                if declared_max_encoded_bytes == 0
                    || declared_max_encoded_bytes > MAX_FINGERPRINT_PUBLIC_INPUT_BYTE_LENGTH
                {
                    return Err(
                        IdempotencyStoreDeclarationError::PublicFingerprintByteCeilingOutOfBounds {
                            actual_bytes: declared_max_encoded_bytes,
                            max_bytes: MAX_FINGERPRINT_PUBLIC_INPUT_BYTE_LENGTH,
                        },
                    );
                }
                Ok(self)
            }
            Self::SecretWrapperDigest { secret_form } => {
                let actual_bytes = secret_form.declared_byte_length();
                if actual_bytes < MIN_SECRET_BYTE_LENGTH || actual_bytes > MAX_SECRET_BYTE_LENGTH {
                    return Err(
                        IdempotencyStoreDeclarationError::SingleUseByteLengthOutOfBounds {
                            min_bytes: MIN_SECRET_BYTE_LENGTH,
                            max_bytes: MAX_SECRET_BYTE_LENGTH,
                            actual_bytes,
                        },
                    );
                }
                Ok(self)
            }
            Self::SingleUseWrapperDigest { single_use_form } => {
                let actual_bytes = single_use_form.declared_byte_length();
                if actual_bytes < MIN_SINGLE_USE_BYTE_LENGTH
                    || actual_bytes > MAX_SINGLE_USE_BYTE_LENGTH
                {
                    return Err(
                        IdempotencyStoreDeclarationError::SingleUseByteLengthOutOfBounds {
                            min_bytes: MIN_SINGLE_USE_BYTE_LENGTH,
                            max_bytes: MAX_SINGLE_USE_BYTE_LENGTH,
                            actual_bytes,
                        },
                    );
                }
                Ok(self)
            }
        }
    }
}

impl InputFingerprintSlot {
    /// Validates `slot_form` bounds and non-zero `slot_digest` and constructs [`InputFingerprintSlot`].
    pub fn try_new(params: InputFingerprintSlotConstructorParams) -> InputFingerprintSlotReturn {
        let slot_form = params.slot_form.validate_bounds()?;
        if params.slot_digest.bytes == [0_u8; KEYED_DIGEST_BYTE_LENGTH] {
            return Err(IdempotencyStoreDeclarationError::ZeroSlotKeyedDigest);
        }
        Ok(Self {
            slot_index: params.slot_index,
            slot_form,
            slot_digest: params.slot_digest,
        })
    }

    /// Returns the zero-based canonical input slot index.
    #[must_use]
    pub const fn slot_index(&self) -> u16 {
        self.slot_index
    }

    /// Returns the validated [`InputFingerprintSlotForm`].
    #[must_use]
    pub const fn slot_form(&self) -> InputFingerprintSlotForm {
        self.slot_form
    }

    /// Returns the non-zero `64`-byte `KMAC256` [`KeyedDigest`] for this slot.
    #[must_use]
    pub const fn slot_digest(&self) -> KeyedDigest {
        self.slot_digest
    }
}

impl InputFingerprintRecord {
    /// Constructs a single-slot [`InputFingerprintRecord`] from validated parts without runtime checks.
    #[must_use]
    pub fn from_single_slot(params: SingleSlotInputFingerprintParams) -> Self {
        Self {
            composite_fingerprint: params.composite_fingerprint,
            slots: vec![params.slot],
        }
    }

    /// Validates `1..=MAX_INPUT_FINGERPRINT_SLOTS` in strictly ascending `slot_index` order.
    pub fn try_new(
        params: InputFingerprintRecordConstructorParams,
    ) -> InputFingerprintRecordReturn {
        if params.slots.is_empty() {
            return Err(IdempotencyStoreDeclarationError::EmptyFingerprintSlotList);
        }
        if params.slots.len() > MAX_INPUT_FINGERPRINT_SLOTS {
            return Err(
                IdempotencyStoreDeclarationError::FingerprintSlotCountExceedsMaximum {
                    actual_count: params.slots.len(),
                    max_count: MAX_INPUT_FINGERPRINT_SLOTS,
                },
            );
        }
        for pair in params.slots.windows(2) {
            if let [previous, current] = pair {
                let previous_slot_index = previous.slot_index();
                let offending_slot_index = current.slot_index();
                if offending_slot_index <= previous_slot_index {
                    return Err(IdempotencyStoreDeclarationError::NonAscendingSlotIndex {
                        previous_slot_index,
                        offending_slot_index,
                    });
                }
            }
        }
        Ok(Self {
            composite_fingerprint: params.composite_fingerprint,
            slots: params.slots,
        })
    }

    /// Returns the composite stage [`InputFingerprint`].
    #[must_use]
    pub const fn composite_fingerprint(&self) -> InputFingerprint {
        self.composite_fingerprint
    }

    /// Borrows the ordered [`InputFingerprintSlot`] slice in place.
    #[must_use]
    pub fn slots(&self) -> &[InputFingerprintSlot] {
        &self.slots
    }

    /// Projects each slot's [`InputFingerprintSlotForm`] in ascending slot order.
    #[must_use]
    pub fn slot_forms(&self) -> Vec<InputFingerprintSlotForm> {
        self.slots
            .iter()
            .map(InputFingerprintSlot::slot_form)
            .collect()
    }
}
