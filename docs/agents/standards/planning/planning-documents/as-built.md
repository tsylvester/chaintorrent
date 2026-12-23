# The as-built record

Part of [Planning documents](../planning-documents.md).

The as-built record states what [adopted code](../../structure/workplan-structure/adopted.md) does, so that planning starts from the product that exists. Only [survey](../../../process/roles/document/survey.md) writes it. A repo with no adopted code has none.

## Its files

- **Inventory** — `docs/planning/as-built/README.md`, from `docs/templates/as-built/as_built_inventory.md`: every adopted package and loose source file, divided into areas; the ways into the product; and the outside services it uses.
- **Area.** An area is an adopted package, or a part of one, that one run can read whole. It has a descriptive kebab-case name and states the paths it covers. Every adopted source file lies in exactly one area.
- **Entry** — `docs/planning/as-built/<area>.md`, from `docs/templates/as-built/as_built_entry.md`: the area's public surface, observations, dependencies, stored data and outside effects, and unknowns.
- **Proposed stories** — `docs/planning/as-built/stories.md`, from `docs/templates/as-built/as_built_stories.md`: the user stories the product appears to serve already, for the owner to answer.
- **Surveyed commit.** Each file states the commit it describes.

## Observations

- An **observation** is one thing the code does, with a descriptive identifier (`OBS-<AREA>-<BEHAVIOR>`), its location as a path and symbol, and how it is known:
  - `tested` — a test in the repo asserts it, and the observation names that test. This says that the test exists, not that it passes.
  - `read` — the code was followed and does it, and no test asserts it.
  - `documented` — a document or comment says so, and the code was not found to confirm it.
- Where a document or comment contradicts the code, the observation states what the code does, and the contradiction is an unknown.
- An **unknown** is what reading could not settle, with what would settle it.

## What it is evidence of

- An observation supports a statement of what exists. It never supports a requirement, an intention, a user's need, a priority, or a reason: those are the owner's ([owner records](owner-records.md)). It may suggest one, which the interview puts to the owner as a draft.
- An observation the owner has said nothing about is preserved behavior ([adopted code](../../structure/workplan-structure/adopted.md)). A chain document neither plans its change nor states it as a requirement.
- A secret is never recorded. A setting is named, and its value is left out.

## Proposed stories

The proposed stories are [proposals](owner-records.md), so the limits above do not stop them from suggesting a user, a need, or a reason. They are written once the inventory, the entry of each area that holds a way in, and every [background](background.md) reading are done, from those files and not from the code.

- **Drawn from the ways in.** A way in shows a user and what they set out to do. A permission or role shows a kind of user. Stored data that one story writes and another reads joins the two.
- **One story, one result.** A story follows one user from a way in to a result they can see or use, through as many areas as that takes. Several ways to the same result are one story. Two results that a user would want separately are two.
- **Shown and guessed are kept apart.** Steps, results, needs, and what is left behind rest on observations. Who the user is and why they want it are guesses, unless a role, a background statement, or the repo's own document says so. Whether anyone still uses it is not guessed at all: the interview asks.
- **Every way in is accounted for.** Each one is used by a story or listed as unexplained. Each need and result that joins nothing is a loose end. A check fails on a way in that is in neither place.

## How deep it goes

The inventory covers the whole repo, and what the repo's own documents say of its purpose, users, and plans. An area gets its entry when planning needs one:

- before the concept interview, where the area holds a way into the product, so that the proposed stories are drafted from it and the [interview](../../../process/roles/document/interview.md) asks only for what it cannot show;
- when a story the owner wants added or changed bears on it;
- when a document run needs a fact about it that no entry holds.

An area nothing has asked about has only its inventory row, which says no more than was read.

## Its states

- A file of the record is **done** when a survey run that did not write its last edit has checked every row against the code, or every proposed story against the files it cites, and changed nothing.
- An **entry is stale** when a commit after its surveyed commit changes a file its area covers. The **inventory is stale** when an adopted source file lies in no area, or an area covers a path that no longer exists. The **proposed stories are stale** when an observation, way in, or background statement they cite is changed or removed, or a new way in is in neither of their lists.
- A stale file is surveyed again, changing only the rows the code no longer supports. An observation that still holds keeps its identifier, and an identifier is never used again for another behavior.
