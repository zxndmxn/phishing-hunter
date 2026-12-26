# phishing-hunter

**It finds lookalike names, and most phishing does not use one.** In an early test,
44 of 794 reported phishing hosts aimed at tracked brands (6%) had a name the rules
noticed. A quiet run does not mean a brand is not being imitated.

It reads the host names in newly logged certificates, scores the ones that imitate a
known brand, and explains each alert.

<img src="docs/hero.svg" width="480" alt="A wanted board: two fake names pinned up with their scores, one for netflix and a group of three for paypal, and three harmless names let go. Made-up names.">

It never visits a suspect site. It reads public certificate logs, registry records
(RDAP) and DNS. Your DNS resolver and the registries see the names it asks about.

## Run it

Needs git and Python 3.12 or newer.

```
git clone --branch v0.3.1 https://github.com/zxndmxn/phishing-hunter
cd phishing-hunter
python3 -m venv .venv && .venv/bin/pip install .
.venv/bin/phishing-hunter demo                 # made-up names, no network, about a second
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

On a day of certificates no version had seen, 6 of v0.3's 94 alerts were false (6.4%) and 86 of 108 names were likely copies.
Against 31,654 reported phishing owners it caught 282, under 1%, because most of them never name a brand.
Labels came from names and facts only, by the author of the rules; the tables and caveats are in [docs/MEASURING.md](docs/MEASURING.md).

MIT licence. The Public Suffix List in `data/` is MPL 2.0 (publicsuffix.org); the
registry list is published by IANA.

---

Use it to protect brands and people, not to visit or test the sites it lists.

By [zxndmxn](https://github.com/zxndmxn) · [kamas.dev](https://kamas.dev) · [MIT](LICENSE)
