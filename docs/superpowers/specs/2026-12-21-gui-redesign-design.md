# GUI redesign: lighter, calmer interface

## Intent
The first version of the interface looked overdone: a dark theme, a large
all-caps header, whole table rows in colour, a paragraph of notes on every
tab and scenario labels. The user wants it simpler and nicer, with nothing
unnecessary (no "Scenario 19" wording). The redesign will be iterated with
screenshots after each change.

## Goals
- Light theme: white / light-grey surfaces, one muted blue accent.
- Normal-size header in regular case; window title stays
  "BUSINESS FILE ENCRYPTION FORENSIC INVESTIGATOR" (assignment requirement).
- Tables with plain rows; only the classification / confidence / result
  column carries a small coloured dot.
- At most one short helper line per tab.
- Dashboard: five stat tiles, classification counts, one-line backup summary,
  and a short identification-vs-decryption note (assignment requirement).
- Remove "Scenario 19" from the app and the report; drop the safety-rules
  panel and "Mode: READ-ONLY" from the window.

## Non-goals
- No change to features or investigation logic.

## Anti-goals
- Decoration, extra panels, or new features.

## Approaches
1. Restyle the existing ttk "clam" theme in GUI.py (chosen: keeps two files,
   no new dependencies, full control of colours).
2. Third-party theme package (e.g. sv-ttk): rejected, adds a dependency.
3. Plain default Tk look: rejected, looks dated on Linux.

## Left to the builder
Exact spacing, font sizes and greys, judged from screenshots.
