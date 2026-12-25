# v0.4 list

Not started. The v0.3 rules stay frozen until this work begins.

| Item | What happened in v0.3 | What to try |
|---|---|---|
| The DHL miss | `...simdhlupdateloginaccess` got no alert: a short brand in the middle of a word needs a known word before it, and `sim` is not one | catch it without bringing back accidental matches such as `rosaliegroup` |
| The `outlook` grouping | four `outlook.` names on unrelated domains were shown as one campaign, because grouping goes by wording alone | also compare the domains |
| Registry retry | one dropped connection set the `.com` registry aside for the whole run, so its names had no age | one more try after a wait, within the 60 lookups a minute |

**No claim about v0.4 before a new test.** The 24 December names and the lists used for v0.3
have been seen. Freeze the v0.4 rules first, then measure v0.3 and v0.4 on a day of
certificates that neither has seen.
