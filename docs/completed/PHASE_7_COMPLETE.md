# Phase 7: the AI layer (closed 2026-12-28, approved 2026-12-28)

Off until a person saves a key and switches it on. One provider at a time: Claude or OpenAI, each
through its own SDK, the least expensive model by default. The key is encrypted and never handed to a
page.

## What it does

- About one finding, when a person asks: what it is, how to see it again, a way to find out whether it
  is real, a draft of a fix, for code a draft diff and whether the line looks reachable or cleaned, and
  another severity as a suggestion.
- About a target, when a person asks: what to look at first, and which findings look like one.

## What holds it

- No tool, no action. It cannot make a finding or change a severity or a status.
- Every sentence names the evidence or the finding it rests on, or the whole answer is refused.
- What a target or a source wrote is fenced as data. Secrets are cleaned a second time.
- Source is sent only around a finding in code, never from settings or key files or a file in which a
  secret was found.

## Repaired after a review (2026-12-28, approved 2026-12-29)

- An accepted group is one line and one in every count. Before, it was so only on the page of the finding
  in front.
- A finding is in one accepted group at most, and a group holds only while the finding in front is open and
  in the list itself. So a group never makes a finding disappear.
- A draft diff is kept only when the lines it keeps and removes are lines the model was given.

## Limits

- Proven with OpenAI `gpt-6-luna` on planted findings. Claude has not been asked with a real key.
- A proposed check is words for a person. The verifier does not run it.
- Ordering sees one line for each finding and at most 80 of them.
- Masking secrets in source by name and shape can miss a short one under an unusual name.
