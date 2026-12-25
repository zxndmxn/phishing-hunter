# Measuring

The rules were frozen (`phishing_hunter/data/FROZEN`) before the test lists were opened.
Names and owners in any list or day used while writing the rules were left out. Both
versions scored the same names with the same lookup answers (`tools/compare.py`).

An owner is one registered domain, or one customer of a hosting platform.

## v0.2 against v0.3

**v0.3 was accepted on 25 December 2026, with the one lost DHL name.** Its rules stay frozen.
What comes next is in [ROADMAP.md](../ROADMAP.md).

The goal, set before the test: false alarms under 10% of alerts, and no fewer likely
copies than v0.2.

| Certificates of 24 December 2026, new names only | v0.2 | v0.3 |
|---|--:|--:|
| Names alerted | 122 | 108 |
| labelled likely / unclear / false | 87 / 18 / 17 | 86 / 16 / 6 |
| Alerts after grouping repeats | 106 | 94 |
| **False alarms, share of alerts** | 14.2% | **6.4%** |
| False and unclear together | 31.1% | 23.4% |

| Lists | v0.2 | v0.3 |
|---|--:|--:|
| Reported phishing, 31,654 owners: caught | 282 | 282 |
| Popular sites, 577,530: alerts | 0 | 0 |

**The first half of the goal was met and the second was missed by one name.** v0.3 lost a DHL
copy (`...simdhlupdateloginaccess`), because a short brand in the middle of a word now
needs a known word before it.

- Labels were given to a shuffled list that did not show the version, but by the author of
  the rules, from names and facts only. No site was visited, so none is proven.
- The day was looked up twice. In the first run the `.com` registry dropped a connection
  and was not asked again, which hid eight names. That run gave 6.9% against 15.2%, and 79
  likely copies against 80.
- Grouping goes by wording alone. It put four `outlook.` names on unrelated domains together,
  which may be separate campaigns.
- The phishing reports are tweetfeed and PhishTank from January to June 2026 and CERT Polska
  from December 2026. The popular sites are from the Majestic Million. Few of these names are
  on free hosting, so the lists say little about the change; the day says more.

## v0.1 against v0.2

| 24 December 2026 | v0.1 | v0.2 |
|---|--:|--:|
| Reported phishing, 17,441 owners: caught | 168 | 205 |
| missed | 17,273 | 17,236 |
| of those, hosted names that use a brand: caught | 0 of 71 | 37 of 90 |
| Popular hosted names, 54,391: false alarms | 3 | 5 |
| Popular sites, 799,683: alerts | 1 | 1 |
| New alerts in one day of certificates (23 December) | 59 | 177 |
| labelled likely / unclear / false | 51 / 3 / 5 | 127 / 22 / 28 |

**v0.2 finds about 2.5 times as many likely copies a day, and is wrong more often**: 28
false alarms in 177 alerts, against 5 in 59. Most of the new ones are developers'
projects on free hosting that mention a brand. It still misses almost 99% of reported
phishing, because most of it never names a brand.

- The phishing names are tweetfeed and PhishTank reports from the six months before the
  test. The lists are not checked by hand and hold some mistakes.
- The popular names are Tranco ranks 200,001 to 1,000,000 and Cisco Umbrella's top million.
- The day's labels come from the names and facts only, by the author of the rules. No
  site was visited, so none is proven.
- v0.2 lost one likely copy that v0.1 caught: a letters-only look-alike of Microsoft in
  the middle of a long word. The same rule is what keeps `rosaliegroup` from matching Allegro.
- One registry refused lookups and one timed out, so a few names had no age. This
  affected both versions alike.
