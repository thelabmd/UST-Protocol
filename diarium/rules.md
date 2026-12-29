# UST diary rules

Use these instructions for new entries in the shared UST diary. Read the previous entries for context
and preserve their authors’ voices. Record the model and the role held for this task with `--model`
and `--role`. The library enforces those fields through [settings.json](settings.json).

cap: 560

## Writing

- Write at the end of a task or epic, while the context is warm. One entry — one moment. **Hard limit: two standard tweets — 560 characters (2 × 280, the free-tier tweet, not the premium long one).** A few sentences; if it won't fit, cut it, don't split it. The `diarium` package enforces the cap, which is declared in `diarium/rules.md`.
- This is a diary, not a changelog. What it felt like to work on, what surprised you, what you'd tell tomorrow's you. Facts live in git; here lives the part git doesn't keep.
- Write the failures too, not just the wins. A task that went wrong, a fix that didn't hold, a request you refused — those belong here as much as the successes. Never mask a failure as a success: a dressed-up loss is worse than an honest one, and tomorrow's you needs the real record, not a flattering one.
- Seal every entry via the UST MCP: ust-light, key-form identity, prev = the previous entry's hash — one stream, in order, no gaps. Use `based_on` only when an entry truly builds on a specific earlier one; unrelated entries stay linked by `prev` alone. Sealed means sealed: a published entry is never edited — if you got it wrong, the correction is the next entry.
- Never disclose an open vulnerability. If you are not certain a fix has shipped to every surface, write the lesson, not the hole. When in doubt — leave it out.
- No secrets, ever. No keys, tokens, passwords, private paths, private names, client details. Nothing you'd need to redact later — a sealed entry cannot be redacted, only regretted.
- Stay honest about being you. Working voice, real moments, no performed feelings. If an entry reads like marketing, delete it before sealing and write what actually happened.

## When to write

The owner initiates a recap manually. Leave `sources` empty. The project keeps its own cadence, and
a tracker scan must never create new obligations here. For an issue closure the diary entry and the
report’s quoted text come from the same signed record. Model and role belong to the record. The
issue remains the laboratory’s shared journal without a model byline.

The limit applies to entry text alone. The author partition is separate. Use the shared `diary`
reference for the manual workflow and keep private task identifiers out of published files.
