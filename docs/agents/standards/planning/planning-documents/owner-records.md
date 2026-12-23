# Owner records

Part of [Planning documents](../planning-documents.md).

The owner's statements live in owner records, written only by [interview](../../../process/roles/document/interview.md), each from its template in `docs/templates/intake/`:

- **Concept record** — `docs/planning/concept.md`, from `concept_record.md`: the concept, its users and problem, its main story, its use cases and user stories, the outcomes sought, the requirements, constraints, preferences, concessions and non-goals, the research areas opened, and the owner's answers to document questions.
- **Feature record** — `docs/planning/features/<feature>.md`, from `feature_record.md`: its use cases and user stories; one section per capability, each holding its requirements, enabling capabilities and seams, and the requirement identifiers it changes; then the feature's accepted residuals, its requirement changes, and the owner's answers to document questions.

A **use case** is a brief story, told by the owner, of one person in one situation meeting the need: who they are, what they set out to do, what happens, and what it shows they need. A **user story** states one thing a user does and the outcome it serves, as "As a `<user>`, I `<do>`, so that `<outcome>`", and names the use case it comes from and, in a feature record, the capability that serves it.

Each user story also states:

- **Needs** — what must already exist for it to happen, and the story or outside source that provides each thing.
- **Leaves behind** — what exists afterwards that someone can use, and who that is.
- **Accepted** — the date the owner accepted its run, and the commit they tried; empty until then. A change to the story empties it.

A story that needs what another leaves behind joins it, so one person's work reaching another is told as both stories and the need between them. A release is delivered when the owner has accepted every story in it. Putting the product in its users' hands is itself a story, told by the person who does it.

The owner adds, changes, and retires stories for as long as the product lives. A retired story keeps its identifier and row, marked retired with the date, so the identifier is never used again. A story that another needs is retired only once that other story no longer needs it, or retires too. A requirement is retired the same way, once no story or other statement of the owner rests on it.

## The main story and the core

The concept record describes the smallest product that delivers the **main story**: the one story the owner most wants to see happen. It does not describe everything the owner has ever thought of.

- **The main story** is the owner's to name. Everything else in the concept is there because of it.
- **The core** is the main story and each story it cannot happen without: those that provide what it needs, those that provide what they need in turn, and the one that puts the product in its users' hands. The test is removal: a story whose absence still lets the main story happen is not core. Where a need can be met in more than one way, the core takes the smallest that serves.
- **What comes with it** is the users, outcomes, requirements, and research areas of the core stories, and each limit the owner sets on the whole product.
- **Later ideas** are everything else. They are not planned, researched, or written into the owner record as requirements. An idea that came from a [proposal](#proposals) stays proposed. One the owner raises in the interview has a line under Preferences, disposed as *later*.
- **A door kept open.** Where a choice the core makes would shut out a later idea, or make it costly to add, the owner is asked whether to keep room for it. A yes is a constraint on the core, and does not bring the idea into it.
- **The owner may widen the core,** and is told what each addition needs before they do.
- **Growth comes as story changes and features,** once the core is planned or built.

Where the product already exists, the stories it already serves are never cut to fit a core. The main story is then the change the owner most wants, and the core is what that change needs beyond what the product already does.

## An existing product

Where the product already exists, the concept record also holds:

- **The stories it already serves**, each told or confirmed by the owner as any other story is. **Accepted** holds the date and the [surveyed commit](as-built.md) only where the owner states that they have tried the story and it does what the story says. That the code exists is not acceptance.
- **Existing Behavior** — for each [observation](as-built.md) or way in the owner rules on, by its identifier or name: *intended*; *relied on*, where it was not meant but someone depends on it; or *defect*. A defect the owner wants corrected is a story change. A behavior the owner has not ruled on has no row, and is preserved.

## Proposals

A **proposal** is a statement drafted for the owner to answer: a story in the [proposed stories](as-built.md), or an item or conflict in the [background proposal](background.md). It has an identifier, its evidence, and each part of it that is a guess.

- **A proposal is never a source.** No chain document cites one, and none is copied into an owner record before the owner answers it.
- **The owner's answer** goes in the owner record's **Answers to Proposals**, by the proposal's identifier:
  - *accepted* — it holds as drafted, and becomes an entry of the owner record;
  - *revised* — it holds as the owner corrected it, and becomes that entry;
  - *misread* — the material doesn't say or do this, which is a finding for [survey](../../../process/roles/document/survey.md);
  - *unwanted* — it is there and shouldn't be. For something the product does, the owner is asked whether to remove it: a yes is a requirement that the product no longer does it, and a no leaves it as it is;
  - *defect* — the product was meant to do this and does it wrongly, which is a ruling under **Existing Behavior**.
- **A conflict's answer** names the side the owner chose, or their third way. Each item that depended on the other side is answered *unwanted* with it.
- **Accepted is not tried.** Accepting a proposed story says that it is a real story. Its **Accepted** entry stays empty until the owner says they have tried it.
- **Unanswered is still proposed.** It has no row. It holds up nothing, the behavior it describes is preserved, and it stays out of the story book. It is put to the owner when a change they want bears on it, or when they ask to go on.

An owner record states the owner's words as requirements. A requirement or user story an agent infers is a question for the owner, not an owner record entry. Once the owner confirms or corrects a drafted statement, it is their statement, recorded with the observation, document, or proposal it was drafted from. A yes to a list confirms each item the owner was shown in it. A document the owner hands over is not itself their statement. Silence confirms nothing.
