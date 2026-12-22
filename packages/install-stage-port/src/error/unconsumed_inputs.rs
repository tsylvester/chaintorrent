//! Move-only [`UnconsumedInstallStageInputs`] and [`UnconsumedInstallStageInputEntry`] constructors, mutation, inspection, by-value extraction, secret-free diagnostics, and test-configuration constant-time equality for [`super`].

use std::collections::BTreeMap;
use std::fmt::{self, Debug, Display, Formatter};

use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseWrapper};

use crate::declaration::InstallStageInputSlot;

use super::interface::{
    UnconsumedInstallStageInputEntry, UnconsumedInstallStageInputs,
    UnconsumedInstallStageInputsParams,
};

pub(super) struct SlotFormMapDebug<'a>(
    pub(super) &'a BTreeMap<InstallStageInputSlot, SingleUseWrapper>,
);

impl Debug for SlotFormMapDebug<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let mut map = f.debug_map();
        for (&slot, wrapper) in self.0 {
            map.entry(&slot.name(), &wrapper.form_descriptor());
        }
        map.finish()
    }
}

impl Display for SlotFormMapDebug<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str("{")?;
        for (index, (&slot, wrapper)) in self.0.iter().enumerate() {
            if index > 0 {
                f.write_str(", ")?;
            }
            write!(f, "{}: {:?}", slot.name(), wrapper.form_descriptor())?;
        }
        f.write_str("}")
    }
}

impl Debug for UnconsumedInstallStageInputEntry {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnconsumedInstallStageInputEntry")
            .field("slot", &self.slot.name())
            .field("form_descriptor", &self.input.form_descriptor())
            .finish()
    }
}

impl Display for UnconsumedInstallStageInputEntry {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}: {:?}",
            self.slot.name(),
            self.input.form_descriptor()
        )
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for UnconsumedInstallStageInputEntry {
    fn eq(&self, other: &Self) -> bool {
        self.slot == other.slot && self.input == other.input
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for UnconsumedInstallStageInputEntry {}

impl UnconsumedInstallStageInputs {
    /// Creates an empty [`UnconsumedInstallStageInputs`] container.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    /// Creates an [`UnconsumedInstallStageInputs`] container holding one move-only [`UnconsumedInstallStageInputEntry`].
    #[must_use]
    pub fn single(entry: UnconsumedInstallStageInputEntry) -> Self {
        let mut entries = BTreeMap::new();
        let _ = entries.insert(entry.slot, entry.input);
        Self { entries }
    }

    /// Moves a canonical `BTreeMap<InstallStageInputSlot, SingleUseWrapper>` into private custody without cloning or reading secret bytes.
    #[must_use]
    pub fn from_entries(params: UnconsumedInstallStageInputsParams) -> Self {
        Self {
            entries: params.entries,
        }
    }

    /// Inserts `entry.input` under `entry.slot`, returning any displaced [`SingleUseWrapper`] intact by move.
    pub fn insert(&mut self, entry: UnconsumedInstallStageInputEntry) -> Option<SingleUseWrapper> {
        self.entries.insert(entry.slot, entry.input)
    }

    /// Removes and returns the [`SingleUseWrapper`] held at `slot`, or returns `None` when absent.
    pub fn remove(&mut self, slot: InstallStageInputSlot) -> Option<SingleUseWrapper> {
        self.entries.remove(&slot)
    }

    /// Returns `true` when zero unconsumed single-use wrappers are held.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns the number of held unconsumed single-use wrappers.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when an unconsumed single-use wrapper is held for `slot`.
    #[must_use]
    pub fn contains_slot(&self, slot: InstallStageInputSlot) -> bool {
        self.entries.contains_key(&slot)
    }

    /// Projects each held slot onto its closed [`SingleUseFormDescriptor`] in canonical ascending slot order without reading raw secret bytes.
    #[must_use]
    pub fn form_descriptors(&self) -> BTreeMap<InstallStageInputSlot, SingleUseFormDescriptor> {
        self.entries
            .iter()
            .map(|(&slot, wrapper)| (slot, wrapper.form_descriptor()))
            .collect()
    }

    /// Consumes `self` by value and moves out the owned canonical map of unconsumed [`SingleUseWrapper`] entries.
    #[must_use]
    pub fn into_entries(self) -> BTreeMap<InstallStageInputSlot, SingleUseWrapper> {
        self.entries
    }
}

impl Debug for UnconsumedInstallStageInputs {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnconsumedInstallStageInputs")
            .field("entries", &SlotFormMapDebug(&self.entries))
            .finish()
    }
}

impl Display for UnconsumedInstallStageInputs {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        Display::fmt(&SlotFormMapDebug(&self.entries), f)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for UnconsumedInstallStageInputs {
    fn eq(&self, other: &Self) -> bool {
        self.entries.len() == other.entries.len()
            && self.entries.iter().zip(other.entries.iter()).all(
                |((lhs_slot, lhs_wrapper), (rhs_slot, rhs_wrapper))| {
                    lhs_slot == rhs_slot && lhs_wrapper == rhs_wrapper
                },
            )
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for UnconsumedInstallStageInputs {}
