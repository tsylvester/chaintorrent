# Concurrent calls

Part of [Families](../families.md).

- Inside a future, no call blocks its thread; blocking work runs outside the future, where the runtime provides for it.
- No lock guard or borrowed cell is held across an await point.
- State shared across concurrent calls has a single owning holder. Where more than one lock guards it, every acquisition follows the one order the holder's module documentation states.

Mechanical resolution, applied when `clippy::await_holding_lock` or `clippy::await_holding_refcell_ref` fires, and applied when authoring so neither fires:

- Find the guard and the await point it spans.
- Move the locked work into a block that ends before the await point, carrying out of the block only the owned values the code after the await needs.
- Where the locked work must span the await, the state moves to its single owning holder, reached by message.
- Never add `#[allow(clippy::await_holding_lock)]` or `#[allow(clippy::await_holding_refcell_ref)]`.
