# No production defaults

Part of [Types](../types.md).

A ternary is not a type guard — a ternary supplies a default value. Default values are prohibited in production code. The only defaults permitted anywhere are declared configuration settings applied by a concrete's or adapter's settings admission (see [families](../../families/configuration-intake.md)) and the documented defaults inside test builders (see [mocks](../../testing/mocks.md)).

In Rust the documented defaults a builder holds are values it computes from its owner's builders, from constants, or from operations a production bound declares. A `Default` bound on a type parameter is not a documented default, and neither is `#[derive(Default)]` over a struct generic in a type parameter, which adds that bound (see [mocks](../../testing/mocks/builders.md)).
