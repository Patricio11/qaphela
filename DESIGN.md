# Qaphela - Design and Experience

The design system and the screen-by-screen experience in one document, so the look and the
behaviour never drift apart. Read with `TO_START_EVERY_SESSION.md` (context, rules, stack) and
`ROADMAP.md` (the phased build).

---

## 1. The idea

**A calm instrument panel, not an alarm.**

A security tool is read by someone who is already a little anxious. If the interface shouts, with
red everywhere and big scary numbers, it teaches the eye to stop seeing. Qaphela does the opposite:
it is quiet and exact, and it spends its small amount of colour only where severity genuinely is.
The screen should feel like a well-made diagnostic readout: dense where it needs to be, but never
loud, and always leading with *what was found and where*, not with a score.

Three principles hold every decision:

1. **Evidence before severity.** The most important thing on any finding is what it is and where,
   with the proof. The severity is a mark that supports it, never a badge that replaces it.
2. **Signal, then noise.** A scan produces a lot. The job of the interface is to put the few things
   that matter at the top and fold the rest away, not to show forty equal rows.
3. **Honest about confidence.** A low-confidence or possible finding never wears the same weight as
   a confirmed one. The eye can tell them apart without reading a word.

### Tells to avoid

- A dashboard that is a wall of identical red tiles.
- A single giant "security score out of 100" as the hero. A number like that hides everything.
- Skull or bug or shield-with-a-tick clip art, hacker-in-a-hoodie imagery, matrix-green terminals.
- A gauge or speedometer. Severity is categorical, not a dial.
- Emoji or a sparkle on anything.
- A chart that exists to fill space.

If a screen could belong to any generic admin template with the logo swapped, it is not finished.

---

## 2. Colour - slate, ink, and five severities

Most of the interface is a cool neutral (slate and paper) with near-black or near-white ink. The
working colour for actions and links is a single blue. The five severity colours are the only
other colours and are used nowhere else. They run cool to warm so the eye reads the ramp without a
legend, and none of them is a pure fire-engine red.

### Light (default)

| Token | Hex | Role |
|-------|-----|------|
| `--bg` | `#F6F7F8` | app background |
| `--panel` | `#FFFFFF` | panels, tables, cards |
| `--panel-2` | `#EEF0F2` | insets, table headers, code blocks |
| `--rule` | `#E1E4E8` | hairlines |
| `--rule-strong` | `#CBD0D6` | dividers, input borders |
| `--ink` | `#17191C` | primary text |
| `--ink-2` | `#4A4F56` | secondary text |
| `--ink-3` | `#5F656C` | captions, quiet icons (AA on every surface, including `--panel-2`) |
| `--blue` | `#1F5FD0` | primary action, links, active nav, focus ring |
| `--blue-press` | `#1A4FAE` | hover and pressed |
| `--blue-soft` | `#E4ECFA` | selected row, active nav background |

Two values were darkened in Phase 0 because the contrast test measured them under AA: `--ink-3` was
`#6B7178` (4.32:1 on `--panel-2`) and `--sev-medium` was `#9A6412` (4.08:1 on its soft tint).

### Severity (used only on findings)

| Token | Light hex | Soft tint | Meaning |
|-------|-----------|-----------|---------|
| `--sev-critical` | `#8E1F3D` | `#F6DEE4` | exploitable now, act today |
| `--sev-high` | `#B23A24` | `#F6DFD8` | serious, fix this week |
| `--sev-medium` | `#855610` | `#F4E7CE` | real, scheduled |
| `--sev-low` | `#4F6B22` | `#E6EECF` | minor or hardening |
| `--sev-info` | `#3C5A66` | `#DCE7EC` | observation, not a flaw |

### Dark

| Token | Hex |
|-------|-----|
| `--bg` | `#0E1013` |
| `--panel` | `#171A1E` |
| `--panel-2` | `#20242A` |
| `--rule` / `--rule-strong` | `#2A2F36` / `#3C434C` |
| `--ink` / `--ink-2` / `--ink-3` | `#ECEEF1` / `#B2B8BF` / `#8A9098` |
| `--blue` / `--blue-soft` | `#6FA0F5` / `rgba(111,160,245,.16)` |
| `--action` / `--on-action` | `#2F6AD9` / `#F6F7F8` |
| `--sev-critical` / soft | `#E88097` / `rgba(232,128,151,.16)` |
| `--sev-high` / soft | `#E8906F` / `rgba(232,144,111,.16)` |
| `--sev-medium` / soft | `#E0B45C` / `rgba(224,180,92,.16)` |
| `--sev-low` / soft | `#A9C06A` / `rgba(169,192,106,.16)` |
| `--sev-info` / soft | `#7FA8B8` / `rgba(127,168,184,.16)` |
| `--scrim` | `rgba(0,0,0,.64)` |

Two themes, light by default, set before first paint so there is no flash. A filled button has its
own `--action` and `--on-action` tokens (in light they equal `--blue`), because the pale link blue
as a fill reads washed out in dark. The scrim is its own dark colour in both themes, never built
from `--ink`. Things that float take a `--rule-strong` border and, in dark, a heavier shadow.

`tests/unit/theme.test.ts` reads both palettes and fails the build if a text pairing drops under
WCAG AA or two layers become too close to tell apart. **Severity is never carried by colour alone:**
every severity also has a word and a mark (section 6), so it survives colour blindness and print.

---

## 3. Type - two faces, each with a job

| Face | Used for | Why |
|------|----------|-----|
| **Inter** (or IBM Plex Sans) | All interface text | a plain, neutral grotesque that does not read as a default |
| **JetBrains Mono** (or IBM Plex Mono) | URLs, file paths, code, request/response, package names, CVE and rule ids, counts | these are read character by character and copied exactly |

Self-hosted. No other faces.

| Role | Face | Size | Weight | Notes |
|------|------|------|--------|-------|
| Page title | Sans | 20px | 600 | tracking -0.01em |
| Section title | Sans | 15px | 600 | |
| Finding title | Sans | 15px | 600 | the most-read line on a finding |
| Body | Sans | 14px | 400 | line-height 1.5 |
| Label, table header | Sans | 12px | 500 | uppercase, tracking 0.04em, `--ink-3` |
| URL / path / code | Mono | 13px | 400 | |
| Evidence block | Mono | 12.5px | 400 | request/response and code, line-height 1.5 |
| Counts and ids | Mono | 13px | 500 | tabular |

Code, requests and responses are always mono in a `--panel-2` block with a copy button. One
formatter (`lib/format.ts`) for durations, counts and timestamps, deterministic on server and
client.

---

## 4. Space, edges, motion, icons

- **Grid:** 4px base. Row height 44px in lists, 52px for a finding row (it holds two lines). Panel
  padding 20px. Page gutter 24px, 16px on a phone.
- **Edges:** radius 6px on panels and inputs, 4px on the severity mark and tags. Structure comes
  from hairline rules, not shadows. Panels sit flat with a 1px `--rule` border.
- **Shadow:** exactly one, for things that float (menus, dialogs):
  `0 10px 28px -14px rgba(10,12,16,.35)`. Nothing else casts one.
- **The severity rail:** every finding row and card has a 3px severity-coloured bar down its left
  edge. It is the one place colour lives in a list, and it lets the eye find the critical rows
  without reading. This is the product's visual signature.
- **Live state:** a running scan step shows a quiet 1px progress line and a steadily updating log,
  never a spinner that says nothing. A pulse is allowed on the single word "Running", short and
  slow, off under `prefers-reduced-motion`.
- **Motion** is short and mechanical: hover 120ms, rail collapse 220ms, rows entering a list 6px
  rise and fade 160ms on first paint only. `prefers-reduced-motion` turns it all off.
- **Icons:** Lucide at 1.5 stroke, 16px in rows, 18px in the rail. Sparingly. No icon in a tinted
  circle.

---

## 5. The shell

### 5.1 Rail (216px, collapses to 60px)

- **Head:** the mark and "Qaphela", the current project name beneath in `--ink-3`. The name links
  to the Projects screen, which is where a project is switched, created or edited.
- **Work:** Dashboard · Targets · Scans · Findings
- **Setup:** Reports · Integrations · Settings · (Part B: Team)
- Active item: `--blue-soft` background, `--blue` text, a 2px bar on the left edge.
- Findings carries this project's open-at-or-above-high count in mono. Nothing else has a badge.
- **Foot:** the Docker status dot (green reachable, amber images missing, red engine down), theme
  switch, collapse.

On a phone (640px and below) the rail gives way to a bottom tab bar: Dashboard, Scans, Findings,
and More (a sheet with the rest and the theme switch). The active tab is blue with a 2px bar on its
top edge.

### 5.2 Top bar (56px, sticky, solid `--panel`, 1px rule beneath)

Left: page title. Right: the primary action for the screen (on Targets, "New scan"), search
(`/` to focus), and the account menu. On a scan page the bar also shows the scan's live status and
elapsed time.

### 5.3 The Docker banner

If the Docker engine is unreachable, a strip sits above the top bar in `--sev-medium` soft:
"Docker engine not reachable. Scans cannot run. Start Docker Desktop." It names the next step and
does not nag once Docker is back.

---

## 6. Components

- **Severity mark.** A small square at 4px radius in the severity colour with a one-letter glyph
  (C, H, M, L, I) and the full word beside it. The glyph and word mean it is never colour alone.
  The same mark prints in black with the letter intact.

- **Finding row.** The core unit. From the left: the 3px severity rail, the severity mark, the
  **finding title** (what it is), then on a second line the **location** in mono (the URL and param,
  or the file and line) and small tags for the category, the confidence, and the tools that agreed.
  On the right: the status and the last-seen scan. The whole row opens the finding. Evidence and
  severity badge never crowd out the title and location.

- **Confidence.** Shown as one of three small ticks beside the severity, or the word
  "possible / likely / confirmed". A possible finding is visibly lighter (its rail is the severity
  colour at reduced weight) so it never reads as loud as a confirmed one.

- **Evidence block.** A mono `--panel-2` block with a copy button. For DAST, the request and the
  response with the interesting line marked. For SAST, the code with the flagged line highlighted
  and a few lines around it. Secrets are redacted in place (`AKIA****************`), never shown
  whole (Rule 9). This block is the proof and is always present.

- **Remediation block.** Plain words: what to change and why. When the AI is on and has drafted a
  fix, it appears here as a diff or snippet, marked "AI", with a copy button and a line saying it
  is a suggestion to review, not applied.

- **Scan step list.** One row per tool: the tool name, a status word (Queued, Running, Done,
  Failed), a duration, and an expandable live log in mono. The log streams while the step runs.

- **Site map panel.** On a finished scan, a compact tree of what was crawled and tested: hosts,
  paths, forms and API routes, with a count of findings on each. It answers "what did it actually
  look at", so an empty result is trustworthy. As built (Phase 2): one root per origin, open to two
  levels, each node with its URL count and the count of this scan's findings at or below it; each
  URL says its method, kind (page, API, form, script, asset), status, parameters and which crawl
  found it. A form that was seen but not submitted says "not requested". Links that lead out of
  scope are not listed; the scan page's Requests line names the hosts the proxy refused.

- **Severity summary strip.** The answer to the single-score hero. One ruled strip with the five
  counts in mono under their marks: `2 Critical · 5 High · 11 Medium · 9 Low · 14 Info`. No gauge,
  no total out of a hundred.

- **Target card.** A project's target: the base URL in mono, the scope, the profile, the last scan
  time and its severity summary, and a "Scan" button. An intrusive profile is labelled.

- **Profile picker.** The four profiles (section B of the roadmap) as a radio list, each with a
  one-line description of what it runs and whether it is intrusive. Choosing Deep shows a short,
  plain confirmation that it sends active probes and must only be used on a target you control.
  As built (Phase 2): a select of the three profiles that exist (Recon, Standard, Deep) with what
  the chosen one runs as the hint. Deep opens a ruled warning block in the medium severity tint
  with one checkbox carrying the full sentence of consent. The form cannot be saved without it,
  and the server checks it again. A Deep scan carries the word "Intrusive" on its page.

- **Identity list (Phase 3A).** On the target page: label, role, kind of credential, and the last login
  result in words. A saved credential is never shown again, only replaced or removed.
  As built (Phase 3A): `/targets/[id]`, reached from the target's name. Check sign-in tries an
  identity without a scan and writes the outcome, Worked or Failed, with the reason in a sentence.
  Under it, Recorded traffic: the import form, what is kept in plain words, and the list of imports.

- **Recorded requests (Phase 3A).** `/scans/[id]/requests`, linked from the scan page. One row per
  request, opening to the request and the answer. Where the session was, it says whose goes there.

- **Sign-out address and routing names (Phase 3C).** Both optional. An identity has a sign-out address
  and how it is sent, with one sentence saying it is opened once, at the end, with a sign-in made for
  it. The target form has "Routing headers and fields of your own", for an application that takes a
  method, path or site from a name only it uses.

- **Disposable setting (Phase 3D).** Its own ruled warning block on the target form, separate from the
  profile, with one checkbox carrying the full sentence: this target holds only test data and can be
  reset, and Qaphela may create, change and delete its own test records on it. Off by default. A
  scan that ran write tests says "Write tests" on its page and lists the records it made and removed.

- **Scanner probes that change something (Phase 3F).** *Built: the nuclei step says how many reviewed templates ran and how many of the profile did not, and is skipped with that reason when none is reviewed. The scan's log names the templates in quarantine that
  the profile would have run, and says that the target was not checked for them. "Changes to the target", its clean-up
  and what needs a person are built for the write tests and the account recovery, and so are the containment panel and the
  confirmation for a contained target. Templates that make something new are built too: they are named in the confirmation, have a
  step of their own, and their requests are in "Changes to the target". None is reviewed as such yet, so none is offered. Templates that change or delete what is
  there are built in the same way. None is reviewed as such yet either. **The warning for UAT is not built, and will not be:** on 2026-12-18 it was decided that no test changes a UAT system. No screen may suggest otherwise.*
  - **Two lines, never one.** "Disposable, according to the operator" and "Containment: verified, not verified or not
    checked". The first never colours or ticks the second. A local or private address says nothing about either.
    Below it, "Next scan: It only reads" with the reason, when there are tests that cannot run.
  - **The containment panel** lists each check with "Yes" or "No" before it, what failed first, and what to do about it. Below,
    folded, how to run an application like this. "Check containment" says "Checking" until the worker is done.
  - **The confirmation for a contained target** is a dialog for one scan. It shows the address, the container, what was checked, what could not
    be, the tests by name with what each leaves behind, and asks whether a volume holds a copy of production data.
    Its two boxes are never pre-ticked, also not when it is opened again, and it says when it ends. "Scan without them" has the
    focus. The scan page says who approved it and when, or that nobody did.
  - **Templates that make something new** are in that dialog by name, as "nuclei template (id)", with who reviewed it, when and why, and "It
    leaves: ... Qaphela does not remove it." The scan page lists the ones that were approved. The step says how many ran, how many
    requests were sent and which matched. A match says "what it leaves is probably on the target", and no match says
    "That does not prove that nothing was made". In "Changes to the target" a row is "Request of the nuclei template (id)".
  - **Templates that change or delete what is there** are in the same dialog, in a ruled block of their own above the others, under
    "Changes or deletes what is already there". Each says "What it does", "What it changes or deletes", and in the weight of a
    name "Qaphela does not revert this automatically. You have to put back what was there yourself." They are never in the
    list of those that only add. In "Changes to the target" a person is asked to put back what was there, and not to remove something.
  - **The warning for UAT** *(decided against 2026-12-18, kept here as what was designed)* is a dialog of its own, in the ruled warning block of the Deep setting. It is offered only for
    a target that the operator named as staging or UAT, and only when a template fit for UAT is there to run.
    - Title: "This test will change the target".
    - Text: "It may create 4 files on `uat.example.com`. Qaphela may not be able to remove them." Then, in bold:
      "Qaphela cannot confirm that this system is separate from production." The number is the real one.
    - The templates by name, each with what it writes, where, and how to remove it.
    - Three boxes, none pre-ticked, all needed: "I am authorised to run these tests on this system." "I have checked
      that it is not connected to production data, payments or real mail." "I will remove anything Qaphela lists as left
      behind."
    - A field: "Type `uat.example.com` to continue". Then "Run these tests" and "Scan without them". The second has the
      focus when the dialog opens, and runs the scan that only reads.
    - The server checks every part again. The dialog says that the approval is for this scan, and that it ends after 30
      minutes in the queue.
    - The scan page keeps "Containment: not verified" and who approved it, and when.
  - **Changes to the target,** a panel on the scan page, unresolved first. One row per attempt with a word, never colour
    alone: Attempted, Not sent, Response received, Effect verified, No effect verified, Unresolved. "Response received" is never
    worded or coloured as a change or as a success. What needs nothing from a person is folded, with its number.
  - **Requests of scanners and sign-ins** are in the same panel, folded under one line with their number and how many had no
    answer. Inside, one row per address: sent, without an answer, held back. Nothing there asks for a person.
    `/changes` has "Sign-in checks" for sign-ins that were tried outside a scan.
  - **Clean-up has its own word:** Pending, Removal checked, Needs a person, Removed according to (name). The last one
    is never shown like the second.
  - **What needs a person** says where to look, what to remove and how to check it. The target's page and the Dashboard
    count these and link to `/changes`, which lists them for the project, also for targets that were removed. "Check again"
    is there only when one read can show something. "I removed it" needs a note. Where nothing was made, it is "I settled it".
  - **Blocked** names the rule, such as "Not run: containment is not verified", and the next step. Scanning that only
    reads stays available.

- **Unauthenticated data exposure (Phase 4A).** *An open requirement, not designed and not built.* Its evidence is
  redacted and never holds a complete sensitive record. The row says what kind of information a visitor could see. Where
  it may be public on purpose, it says "Needs a decision" and is not shown as a finding.

- **Write recipes (Phase 3D).** `/targets/[id]/writes`, linked from the target page. First what it is for
  and whether it can be used, then "Find recipes", "Recipes" and, only when there are any, "Needs manual
  testing" with the reason for each. A recipe lists its requests and says Confirmed, Not confirmed yet or
  Needs changes. The confirm dialog shows every value that will be sent, and its box is never pre-ticked.
  The scan page lists test records with a word each: Removed, Left behind, Still there, Not made.
  When an address has no `{id}`, the dialog asks which field of the body names the record. "Who may read
  such a record" starts at "Others may read it, or not sure"; only with "Only its owner" is reading
  tested, and up to five more reads by POST can be added. "Fields are sent as" also offers GraphQL, with a
  document for each request, and a form token has its own three fields: the page, where it is found and
  where it goes. "Form with a file" asks for the file's field and its kind (text, PNG or PDF), and how the other
  requests send their fields. The recipe's line then says so, such as ", a png file in photo". Fields inside others
  are typed as JSON, and an address may hold `{id}` in its query.

- **Write test results (Phase 3D).** On the scan page, right under the findings: "Write tests", one row
  per attempt with a word first, never colour alone: Got through, For you to judge (an administrator
  could), Not known, Not tested, Held. Worst first. Then "Test records", and "Account recovery" with
  Weak, Not known or Held for each check. Every row says in a sentence what happened.

- **Account recovery (Phase 3D).** A panel on the write recipes page: the throwaway account, the mailbox
  and the two requests, with Confirmed, Not confirmed or Needs changes. The dialog says that the
  application's mail has to go to the local mailbox and nowhere else. Its box is never pre-ticked. A
  second throwaway account, the minutes a token lives (1 to 10080) and the number of wrong codes (10 to 100) are
  optional, each with the check it is for. Where a token lives longer than an hour, the result is "Not known" at first
  and says after which time the next scan can tell.

- **Access table (Phase 3B).** Routes down the side, identities across the top. Each cell has a word,
  never colour alone: Allowed, Withheld (it answered, without the private value), Refused, Not tested,
  and "Not expected" where what happened differs from what a person confirmed, or where a leak was
  proven. Open questions say "Needs a decision". Order: not expected, then records that more than
  their owner can open, then other questions, then the rest. "Not expected" opens the finding. It scrolls inside itself at 360px.

- **The second sign-in step (Phase 3E).** Nothing new to fill in. It is tested with the session of an identity that has
  two-factor codes, and the step says what was tested. On the access table, an administrator's account that signs in with
  a password alone gets a sentence that asks a person to decide. It is never shown as a finding.

- **Attack path (Phase 5).** A numbered list of steps, each linking to its finding and evidence, with
  the link to the next step marked Proven, Supported or Unproven in words. A drawing of the same
  steps sits beside it and is never the only way to read it. The parts' own severities are always
  shown beside the path's rating.

- **Status control.** A finding's state: New, Triaged, Confirmed, False positive, Accepted, Fixed,
  each a menu item, each needing a note for the suppressing ones. A suppressed finding stays
  suppressed on the next scan (Part B, Phase 13) and says so. As built (Phase 2): a select, a
  sentence under it saying what the chosen status means, a note field that turns "required" for
  False positive and Accepted, and Save. Every change is a row in the finding's History with its
  note, and an audit entry.

- **Diff view** (`/scans/[id]/compare`, built in Phase 5). A scan compared with the finished scans of the
  same target before it. Each finding is followed back to the last scan that saw it. Up to five grouped
  sections: New, Came back, Still there, Not seen again, Not looked for. "Came back" and "Not looked for"
  are shown only when they hold something.
  - "Not seen again" is said only when the scan looked: every step that reported the finding ran to its
    end, signed in as the same people, and the step or the crawl asked at the place of the finding, where
    that was recorded for both scans. Otherwise the finding is under "Not looked for", with the reason
    as a sentence. The page never says "resolved" or "fixed": a scan that did not see a thing has not
    shown that it is gone. A person sets the status.
  - A finding that a person had marked fixed and that the scan found again says so on its row.
  - Severity is shown by the same mark as in the list. No colour says "good" or "bad" for a group.
  - "Compare with another scan" opens a list of the earlier scans of the target. Choosing one compares
    with that scan alone (`?with=`), in four groups, and the page says that the scans between are left
    out. A scan that failed or was cancelled is in the list and says so.

- **Empty, loading, running, failed, blocked states.** One sentence and one action each. Blocked
  names the rule (out of scope, Docker down, stale, role). No illustration.

- **Skeleton, toast, dialog, menu, switch, checkbox, tabs, table.** One of each, used everywhere.

### 6.1 Nothing default

Every control is a Qaphela component in `components/ui/`, drawn from the tokens above. No native
`<select>`, no `alert`/`confirm`/`prompt`, no browser focus outline, no default scrollbar, no
default link blue. Still real underneath: a button is a `<button>`, an input is an `<input>` with a
`<label>`. A lint rule fails the build on a raw form element outside `components/ui/`.

---

## 7. The mark and the voice

- **Mark:** a small square made of a magnifier over a grid of cells with one cell marked. Ink on
  the panel, no gradient. It reads as "look closely at every cell".
- **Wordmark:** "Qaphela" in the sans at 600.
- **Voice:** plain, exact, calm. Sentence case. Active verbs. A finding is described by its
  behaviour and its evidence, never by adjectives like "dangerous" or "catastrophic".
- **About findings:** say what it is and where, then the severity and why that severity. "Reflected
  parameter `q` returns unescaped input on `/search`. High, because it runs without authentication."
- **About confidence:** never dress a possible finding as confirmed. "ZAP flagged this as possible;
  no code path was confirmed. Worth a manual check."
- **Errors:** what failed, whether the scan saved anything, what to do. No apology, no jokes.
- **AI output** is marked "AI" until a person has read it, and always sits beside the evidence it
  used.

---

## 8. Screen by screen

### Dashboard (`/`) - per project
The severity summary strip of the open findings; anything that needs attention (a failed scan, Docker
down, a last scan that found something new at High or above, with a link to its comparison); the
targets, each with the last scan of it that finished, that scan compared with the scans before in one
sentence, and the trend; open findings by category, each a link into the list. Left-aligned, not centred.

The trend is a small line for each target (240 by 64): how many findings each of its last ten finished
scans saw, oldest on the left, from a zero baseline. One series in the ink of the text, so no legend and
no severity colour: it says how many, not how bad, and it is no score. Each point has a larger target for
the pointer with the time, the profile and the numbers, and the same numbers are a table under
"The numbers". A scan of another profile than the last one is a hollow point, with one sentence under
the line that says so: it looked for other things, and its count is not to be read against the others.
The numbers are the ones the scan kept when it ended, so a finding that is rated again later does not change
the past. A scan from before the counts were kept is counted as its findings are rated today: one sentence
under the line says how many such scans there are, and their numbers carry a star in the table.

### Projects (`/projects`)
A table of projects: name, stack, repo path, target count. The current one is marked. Switch to,
Edit, and New project. Reached from the project name in the rail head (and from More on a phone).

### Targets (`/targets`)
The registry. Each target is a card: base URL, scope, profile, last scan and its summary, Scan.
New target is a short form: URL, host and path scope, profile, optional repo path to mount, and
(Phase 3A) its scan identities. The scope fields are the control that keeps the scanner in bounds, so they
are explained in plain words on the form.

### Scans (`/scans`, `/scans/[id]`)
The list of scans with target, profile, when, duration, and summary. The scan page: while running,
the step list with live logs and the elapsed time; when done, the site map (what was tested) and
the finding list for that scan, with one line that compares it with the scans before and a link to the
diff view. A retest (built in Phase 5) has the same page under the title "Retest of a finding of" and the
name of the target, with a link "The finding", a first panel that says what a retest is and that it is in no
comparison, and no comparison line. Retests are not in the list of scans. The "What was scanned"
panel has a Requests line: how many the egress proxy let through, how many it refused and to which
hosts, how many it refused for their method because the profile does not send them, and how many
because a header, the query or the body asked for another method, path or site.

### Findings (`/findings`, `/findings/[id]`)
The explorer across the project: filter by severity, category, tool, status, target; sort; search.
The filters live in the URL, so a filtered list can be bookmarked or sent to someone. "Open" is a
status filter of its own: everything not False positive, Accepted or Fixed.
Rows lead with what and where. The finding page: the title and location, the severity with its
reason, the confidence, the evidence block, the description, the reproduction, the remediation (and
the AI fix if on), the references, the tools that agreed, the first and last scan it was seen in,
and the status control. Correlated findings show both evidences in one place.
*Built in Phase 4A:* a finding in CISA's catalogue of known exploited vulnerabilities is listed first in the default
order, above any severity, with a plain bordered mark "Known to be exploited" and no colour of its own. Its page has
a panel of that name above "Why this severity": the sentence, the product and that the match is by the CVE number alone, what CISA asks, and that neither the
severity changes nor the target is said to be attacked. The words of the catalogue are shown as plain text.
*(Changed in Phase 5: the panel now says that it is listed first and rated at least High.)*

*Built in Phase 5:* the panel "Retest", under the status control. It says what a retest runs
("It crawls the target, starting also from the address of this finding, and runs the step config."), each
sentence a paragraph of its own: who it signs in as, a step that runs too because another works from it,
that ZAP runs its active scan on Deep, that the session test signs the accounts out and in, or that only the
source folder is read and nothing is sent. It has one button, "Test this finding again", which opens the page of the run. When the finding cannot be retested
there is no button and no disabled one: the panel says why in a sentence and names a scan of the target. Under
the button, the last five retests, each a link with its date and one sentence: "The retest is running.",
"Seen again: the finding is still there.", "Looked for and not seen. Whether it is fixed is for a person to
say.", or the reason it did not look, ending "It says nothing about the finding." No colour and no mark says
"passed": a retest that did not see the finding is not a verdict. While a retest runs, the Scan button of
the target is disabled, as it is while a scan runs.

*Built in Phase 5:* the rating. "Why this severity" lists the tool's own reasons first and then one sentence for
each thing that moved the severity, starting "Raised from" or "Rated". Under them, in the quieter ink, "Also looked
at, and it changed nothing:" with a sentence for each signal that was read and moved nothing: a CVSS vector that
says the same or less, an EPSS score below the threshold, a verified verdict, who reached it, an attack path. No
score is drawn as a gauge or a colour: a number stands in its sentence, with its date.

*Built in Phase 4A:* the scan's page has a row "Packages" under "What was scanned" when the scan stored a list of
packages: how many, in how many files, which tool, and a plain link that saves the document. No row without a list.

*Built in Phase 4A:* a finding of a package that the source does not import has a plain tag "Not imported by the
source" in the list, and comes after the other findings of its severity in the default order. The reason is one of
the sentences under "Why this severity". An imported one has no tag: its reason names the files.

*Built in Phase 4A:* a finding of a secret never shows the value, not even a part of it. Its evidence is plain text:
the rule, the file or the address, the line, the commit, and "Value: not kept". The same holds for a file of
settings that a target hands out: the names of the settings, and "Values: not kept". And for what a visitor who is
not signed in is handed: the kinds of values, how many of each, the names of the fields, and "Values: not kept". Such
a finding with no decision behind it has a title that ends in a question, "Is it meant to be public?", and low
confidence. The access table gets a line for its route, where a person answers for "Signed out". A stored answer on
the requests page shows `****` where a personal or financial value was, and an email address keeps its domain.

*Built in Phase 5:* a weakness that several tools reported, each in a finding of its own, is one row in the list. The
row has a tag for every tool that reported it. The page of the finding in front has a panel "The same weakness, as
other tools reported it": for each other finding its title as a link, its tool, the severity that tool gave, why the
two are the same, and its evidence. The page of a finding that stands behind another says so under its title, with a
link to the one in front. No colour and no mark of its own.

*Built in Phase 5:* a finding that a second method tested has a plain tag in the list, "Verified" or "Not found
again", and no tag when nothing tested it. "Details" on its page says "Verified by a second method", "A second
method did not find it again" or "Not verified by a second method". What the second method asked and saw is one more
block under "Evidence", named `verifier:second-fetch` or `verifier:browser`, with its sentence first. A finding that
was not found again keeps its place, its severity and its colour.

*Built in Phase 5:* attack paths (`/findings/paths`, a link in the bar of the findings page, no entry of its own
in the rail). One panel for a path. Its header says how many steps on which target and how it is rated, or that it
is not rated. On the left the steps as a numbered list: the finding's title as a link, its severity mark, its
address, the evidence block, who saw it, and under it "Leads to step 2: proven." with the sentence that says why.
On the right a drawing of the same steps: a box for each, an arrow between, a whole line for proven, a broken one
for supported and a dotted one for not proven. The word stands beside the line, so the line never says it alone.
A link whose finding the last scan did not see again is shown as not proven, and its sentence says "so this
path may be closed". The path then says "Not rated". Nothing is hidden: the steps and their evidence stay.
No colour of its own. The page of a finding in a path has a panel "What it leads to" before "How to fix it".

### Reports (`/reports`)
Generate a scan report (HTML to print, stored PDF) or a target-over-time report. Export JSON,
SARIF and CSV. Every export is audited.

### Integrations (`/integrations`)
One card per integration. **AI:** Claude or OpenAI, one at a time, the model, the key entered here,
never shown again after saving, encrypted at rest, with a Test button that makes a real call and
says plainly what worked. **Scanner images:** which images are pinned and present, with a Pull
button. (Part B: email and chat notifications, the CI token.) Every change and test is audited.

### Settings (`/settings`)
Project profile and the host repo paths Docker may mount. Default scan profile. Concurrency and
time caps. (Part B: Team, roles, 2FA.)

---

## 9. States every screen has

- **Loading:** a skeleton that matches the final layout.
- **Empty:** one sentence and one action ("No targets yet. Register the app you want to scan.").
- **Running:** live steps and logs, elapsed time, a quiet progress line.
- **Failed:** which step failed, the tail of its log, whether partial findings were saved, what to
  do.
- **Blocked:** names the reason (out of scope, Docker down, stale import, role) and the next step.
- **Read-only:** for viewers, actions are absent, not disabled.

---

## 10. Responsive, accessibility, print

- **Responsive:** every screen works at 1280px, 820px and 360px, checked by a test that walks each
  route and fails on sideways scroll. At 820px the rail collapses to icons. At 640px and below the
  bottom tab bar takes over. At 360px the finding row stacks with the title and location leading,
  and the evidence block scrolls inside itself, never the page.
- **Accessibility:** WCAG 2.2 AA in both themes. Full keyboard operation with a visible blue focus
  ring. Every severity has a letter and a word, never colour alone. Tables have real headers.
  Dialogs trap focus and return it. Targets at least 40px. Text to 200%.
- **Print:** a scan report prints cleanly in black on white with the severity letters and marks
  intact and the evidence blocks readable.

---

## 11. Build order for the interface

1. Tokens, the two faces, the 4px scale, both themes with no flash.
2. The shell: rail, top bar, the Docker status dot and banner.
3. Severity mark, finding row, evidence block, the severity rail. Get these right first; every
   screen is made of them.
4. Severity summary strip and the Dashboard.
5. Table, then the Findings explorer and the finding page.
6. Target card and the new-target form with the scope fields.
7. Scan page: step list, live logs, site map.
8. Reports and Integrations.
9. States, the 360px pass, dark pass, print pass.

*Qaphela (working name) · A calm instrument panel · Light default, dark companion*
