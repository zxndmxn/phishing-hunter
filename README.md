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
.venv/bin/phishing-hunter scan 2026-12-22      # one finished UTC day, several hours
.venv/bin/phishing-hunter check 2026-12-22     # public records, at most 60 lookups a minute
.venv/bin/phishing-hunter report 2026-12-22    # the strongest alerts, names written with [.]
```

Nothing runs in the background. Each step can be stopped and run again. A full day is
about 147,000 files and 920 MB. The first one stopped on 8 read timeouts and needed
the `scan` command again each time.

## Scoring

| Points | What |
|-------:|------|
| 45 | look-alike characters, or a real brand domain written inside the name |
| 25 | the brand as a word of its own, or one typo away |
| 20 | the brand inside a longer word |
| +15 | a lure word such as `login` |
| +5 | a customer name on a hosting platform |
| +20 / +10 | registered within 7 / 30 days |
| +10 | accepts mail |
| = 0 | every name server belongs to the brand |

60 or more is an alert.

## The agent

It gets numbered facts that the code collected, and has no tools. Every sentence it
writes must cite a fact number; an invented number, a host name or a link gets the
answer thrown away. **v0.1 has no live model**: it only replays recorded answers
(`--recorded tests/recorded`).

## Network care

One reused connection per certificate log, at most 1,200 requests a minute to each,
and the run stops at the first error. Lookups are capped at 60 a minute and stop
after three network failures in a row.

## Limits

- Phishing on an unrelated, hacked or shared address is not seen at all.
- Only Let's Encrypt's Sycamore and Willow logs are read, and only the shard for
  certificates expiring January to June 2027. Both need changing when it ends.
- The brand list is short. A brand's own unlisted domain can raise a false alarm.
- "possibly blocked" means the registry knows the name and the resolver does not.
- Nothing is proven: no page is opened.

## Measuring

The rules were frozen (`phishing_hunter/data/FROZEN`) before measuring, and
`measure` refuses to run if they changed.

### Held-out lists, 24 December 2026

| List | Names | Noticed | Alerted domains |
|---|--:|--:|--:|
| phishunt (reported phishing) | 751 | 488 | 16 |
| tweetfeed, one month (reported phishing) | 795 | 73 | 11 |
| Tranco ranks 100,001 to 200,000 (popular sites) | 100,000 | 87 | 0 false alarms |

"Noticed" means a rule matched the name, at any score. Few noticed names reach the
alert score. In phishunt, 459 records were noticed and 16 alerted: 260 of the misses
sit on a hosting platform, where there is no age or mail record to add points, 133
had a name too weak to look up, 42 were older than 30 days, 4 had no registry date
and 4 were recent but under 60. **The cutoff nearly shuts out free hosting.**

phishunt is partly built from certificate logs, so it favours name matches.

### One day of certificates, 22 December 2026

37.6 million log entries, 13,954 domains noticed, 797 lookups (1 failed), 81 alerts.

| Hand label, from the name and facts only | Alerts |
|---|--:|
| likely copying the brand | 65 |
| unclear | 12 |
| false alarm | 4 |

No site was visited, so none is proven, and the labels were made by the same hand as
the rules. 2,822 noticed domains had no registry to ask for a date, nearly all of
them under `.ph`. Two registries stopped answering during the run.

MIT licence. The Public Suffix List in `data/` is MPL 2.0 (publicsuffix.org); the
registry list is published by IANA.
