# phishing-hunter

**It finds lookalike names, and most phishing does not use one.** In an early test,
44 of 794 reported phishing hosts aimed at tracked brands (6%) had a name the rules
noticed. A quiet run does not mean a brand is not being imitated.

It reads the host names in newly logged certificates, scores the ones that imitate a
known brand, and explains each alert.

It never visits a suspect site. It reads public certificate logs, registry records
(RDAP) and DNS. Your DNS resolver and the registries see the names it asks about.

## Run it

```
python3 -m venv .venv && .venv/bin/pip install .
.venv/bin/phishing-hunter scan 2026-12-22      # one finished UTC day, a few hours
.venv/bin/phishing-hunter check 2026-12-22     # public records, at most 60 lookups a minute
.venv/bin/phishing-hunter report 2026-12-22    # the strongest alerts, names written with [.]
```

Nothing runs in the background. Each step can be stopped and run again. A full day is
about 130,000 to 150,000 files and 850 to 950 MB, and takes one to three hours.

## Scoring

| Points | What |
|-------:|------|
| 45 | look-alike characters, or a real brand domain written inside the name |
| 25 | the brand as a word of its own, or one typo away |
| 20 | the brand inside a longer word |
| +15 | a lure word such as `login` |
| +20 / +10 | registered within 7 / 30 days |
| +10 | accepts mail |
| -15 | a look-alike spelling registered over five years ago |
| = 0 | every name server belongs to the brand |

60 or more is an alert. Alerts that copy the same brand with nearly the same wording are shown
as one, with the number of repeats.

On a free hosting platform such as `pages.dev` the age and mail records belong to the
platform, so the part the visitor chose is scored instead:

| Points | What |
|-------:|------|
| 45 / 25 / 25 / 20 | the same brand signs as above |
| +15 | the visitor chose it (not given to a real domain copied whole, or to a letters-only look-alike of an ordinary word) |
| +25 | a lure word in the same label as the brand |
| -25 | a developer's word such as `oauth`, `webhook` or `clone` |
| -15 | the only lure is a weak one, such as `help` or `update`, beside an unrelated word |

Names a platform makes up itself, such as `someone-gmail-com-s-account`, are ignored. So are
delivery networks, where the name belongs to whoever owns the real domain.

## The agent

It gets numbered facts that the code collected, and has no tools. Every sentence it
writes must cite a fact number; an invented number, a host name or a link gets the
answer thrown away. **There is no live model yet**: it only replays recorded answers
(`--recorded tests/recorded`).

## Network care

One reused connection per certificate log and at most 1,200 requests a minute to each.
A file whose connection drops gets one second try after 30 seconds, six an hour at
most for both logs together. After that, or on any error answer, the run stops.
Lookups are capped at 60 a minute and stop after three network failures in a row. A
registry that fails once is not asked again in that run, so its names get no age.

## Limits

- Phishing on an unrelated, hacked or shared address is not seen at all.
- Only Let's Encrypt's Sycamore and Willow logs are read, and only the shard for
  certificates expiring January to June 2027. Both need changing when it ends.
- The brand list is short. A brand's own unlisted domain can raise a false alarm.
- "possibly blocked" means the registry knows the name and the resolver does not.
- Nothing is proven: no page is opened.

## Measuring

The rules were frozen (`phishing_hunter/data/FROZEN`) before the test lists were opened.
Names and owners in any list or day used while writing the rules were left out. Both
versions scored the same names with the same lookup answers (`tools/compare.py`).

An owner is one registered domain, or one customer of a hosting platform.

### v0.2 against v0.3

**v0.3 was accepted on 25 December 2026, with the one lost DHL name.** Its rules stay frozen.
What comes next is in [ROADMAP.md](ROADMAP.md).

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

### v0.1 against v0.2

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

MIT licence. The Public Suffix List in `data/` is MPL 2.0 (publicsuffix.org); the
registry list is published by IANA.
