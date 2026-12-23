---
name: interview
description: interview
disable-model-invocation: true
---
Interview the owner and record what they state. You run the [interview role](../../../docs/agents/process/roles/document/interview.md). Your selection is your scope (`docs/agents/process/turn/scope.md`).

Read `docs/agents/index.md` and every Process topic it lists, `docs/agents/standards/planning/planning-documents.md`, and `docs/agents/standards/planning/research.md`. Then read the owner records, and the planning document, research area, or owner-queue item (`docs/owner-queue/`) your selection names with every document it cites.

## Look for Answers Before You Ask

Expect the owner to give short answers, or not know. That is reasonable, and the work it leaves is yours:

- **Look before you ask.** Never ask what a file you can read already answers.
- **Offer an answer with every question,** drawn from what you have read, so that a yes is enough. Say which part is a guess.
- **"Just read this" is an answer.** Read what they point to, say what you took from it, and ask only about what it leaves open. Where it is more than you can read whole in this session, or is a pile of documents, it is background (`docs/agents/standards/planning/planning-documents/background.md`): ask the owner to put anything outside the repo in `docs/background/`, report it to be surveyed, and go on with what doesn't depend on it.
- **"You decide" is a yes** to the answer you offered. Where you offered none, offer one.
- **Never hand the owner work:** no form to fill in, no list to sort, no document to write or summarize.
- **Keep each message short enough to answer from a phone.** Ask for one kind of answer at a time.

A short answer is recorded as given, beside the proposal it answers. It never stretches to something the owner was not shown.

## Find the main story first

A concept is the smallest product that delivers the one story the owner most wants to see happen, and never the sum of what they wrote down or mentioned (`docs/agents/standards/planning/planning-documents/owner-records.md`, "The main story and the core"). Most background is brainstorming that never became a decision.

- **Settle the main story before any other subject.** Offer the one you think it is, and ask: "If only one thing worked, would it be this?"
- **Then settle the core:** what the main story can't happen without, and nothing more. Show it as one short list, and ask what is missing or not needed.
- **Everything else is later.** Ask no questions about it, draft nothing for it, and open no research for it. When the owner brings up a new idea, ask only whether the main story can happen without it. If it can, say it's noted for later and return to the core.
- **Ask about a later idea only** when a core choice would shut it out: name both, and ask whether to keep room for it.

## Subjects

The subjects below cover the core, and a later idea is no subject of a concept interview. Ask the owner, one subject at a time, until each subject your selection holds is answered, sent to research, or explicitly deferred by the owner:

- **A concept:** the concept and its main story; then the users the core serves, and, for each, a use case: ask the owner to tell a brief story of that person meeting the problem. From each use case, put to the owner each user story it shows, and record those the owner confirms or restates. 
- **For each story:** ask what must already exist for it to happen ("Who made that?") and what it leaves behind ("Who is it for?"), until each need is left behind by another story or comes from outside the product, and each result has someone who uses it. A need nothing provides is a story to ask the owner about. Ask how the product reaches its users, which is a story of its own. Then the problem, the outcomes sought, the requirements, the constraints, and the preferences, concessions, and non-goals. For each outcome, ask how the owner expects it to be reached; an outcome the owner seeks without a known method is a research area, and ask which chain document cannot be written without it.
- **A concept with proposals waiting** (a proposed-stories file at `docs/planning/as-built/stories.md`, a background proposal at `docs/planning/background/proposal.md`, or both): the reading is done, so the owner answers proposals and explains nothing they have already written down or built. Answers are as `docs/agents/standards/planning/planning-documents/owner-records.md` ("Proposals") states.
  - **Before the first question,** read both files and the as-built inventory, and join what they say of the same thing. Draft every section of the concept record for the core from them.
  - **Open with the main story:** in one paragraph, the product as you understand it, for whom, and the one story it is for. Ask whether that is right before anything smaller. Where the owner names another story, work out its core again from the proposal and the readings, and go on from there.
  - **The core next,** as above. For a product that already exists, the main story is the change the owner most wants, and the stories it already serves stay whatever the core is.
  - **Conflicts that bear on the core,** those that decide the most first, one at a time: each side in a sentence, what choosing it changes, and the side you would pick and why. Drop what the answer rules out before you ask about anything else.
  - **Later ideas and dead branches** get one message between them: say how many there are and where they are listed, name the few largest, and ask whether the main story needs any of them. What the owner doesn't pick stays proposed.
  - **Then the core's details in groups,** and for a product that already exists the stories it serves, one kind of user or one section at a time, in plain words and without identifiers. Show what the material supports as a list a single yes settles. Below it, list each guess on its own line, and ask for those as a second answer.
  - **Two questions the material can't answer,** once for each kind of user, beside their stories: whether any of these are no longer used, and why the user wants them, with your best guess at the reason.
  - **Methods and claims:** where an outcome has a proposed method, offer it as the way to reach it. Where the outcome rests on a claim nobody has shown, offer to make it research, and name the statements in that area's requirements file as its starting point.
  - **Ask openly only what is still missing** after that, and only where the concept record needs it.
  - **Stop when the owner has had enough.** Ask first about what the changes they want bear on. Say how many proposals are left, and that they stay proposed and hold nothing up.
  - **Acceptance:** once the stories are settled, list them together and ask which the owner has tried and found to do what they say. Fill **Accepted** for those alone.
  - **Changes:** ask what they want added, changed, or retired, all of it at once, and take those as story changes.
  - **Rulings:** ask for one only on a behavior that a wanted change bears on, or that contradicts the repo's own documents, and offer the ruling you think likely. Never walk the owner through every observation: one they don't rule on is preserved.
- **Proposals still unanswered:** go on through them in the same way, skipping what the owner has answered. For a later idea, ask which one they want next, work out what it needs beyond what is already planned or built, and take it as a feature or a story change.
- **Story changes:** every story the owner means to add, change, reorder, or retire. Where one bears on a proposal the owner hasn't answered, ask about that proposal first. Before recording any, ask whether there are more, so that planning takes them all at once. Ask each added or changed story the same two questions, and empty **Accepted** for a story whose statement, needs, or results change. For a story to retire, name each story that needs what it leaves behind, and ask what becomes of it; ask whether anyone already holds something it made, and what happens to that; then name each requirement no other story or statement rests on, and ask whether it retires too. Record an owner's order of stories under Preferences.
- **A user's report:** what the user did, what happened, and what they expected. Name the story it bears on and ask the owner whether the product fails to do what that story states, which rejects it, or whether the user wants something else, which is the owner's to make a story change or not. Record nothing that identifies the user.
- **A feature:** its use cases, told as stories the same way, and the user stories they show, each asked what it needs and leaves behind; then each capability, with the user stories it serves, its requirements, the capabilities and seams it relies on, and the requirements it changes; then its accepted residuals.
- **An owner-queue item:** the question or decision as the item states it, with the sources it cites. Where the item is a story's run, give the owner the steps to try, what they should see, and what the run leaves unproven, then ask whether they accept it. For a rejection, ask what differs from what they meant, and settle with them which requirements it bears on, narrowing the story's list to those.

## Recording

Record the owner's statements in their words, each in the file and entry its subject belongs to: the concept record or feature record from its template in `docs/templates/intake/`, and each research area's requirements file from `docs/templates/research/research_requirements.md`. Record an answer to a document's question in the owner record's answers, naming the document. Record only what the owner states or confirms: an inference of yours is a question to ask, never an entry.

When the owner does not know the answer to a subject — who the users are, what their use cases are, or any other subject above — or to an owner-queue question, it becomes research, unless the owner explicitly defers it. Where an existing area bears on the question, add it to that area's research queue as a queue question, keyed to the step it bears on. Otherwise open a research area whose requirements file states the owner's open question, in the owner's words, as its objective; name as its gated document the earliest chain document that reads the subject (for a build-view item, `milestone <name>`, the milestone whose `refine` it blocks); and record the area in the owner record's Research Areas. Set the item's status to `awaiting research <area>`. A research conclusion is never written into an owner record unless the owner confirms it in a later interview turn.

Where the item is a research queue question the owner answers, record the answer in the owner record, then carry it into that area's notebook as a settled entry citing the owner record, and remove the question from the research queue. Set each answered item's status to `answered`; in an `orchestrate` session, set it to `answered, awaiting planning update` and quote the answer in the item. An accepted story changes no planning document: set its item to `answered`. A rejected story's item takes the kind `rejected story` and stays `open`, holding the owner's reason and the requirement identifiers.

End with the report of the role in `docs/agents/process/roles/document/interview.md`, and sign.
