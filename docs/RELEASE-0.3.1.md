# v0.3.1 release notes (draft)

First public release. phishing-hunter reads newly logged certificates, scores names that imitate
a known brand, and explains each alert. It never visits a suspect site.

**Most phishing does not use a lookalike name, so most of it is not caught.**

New since v0.3.0:

- `phishing-hunter demo` shows an alert, a grouped campaign and ignored names in about a
  second, with made-up names and no network.
- Error messages from a server can no longer send control characters to the terminal. Names from
  certificates were already safe, and tests now cover both.
- The measuring tables moved to `docs/MEASURING.md`.

The scoring rules are the same as in v0.3.0 (fingerprint `820189a79a9c0c92`), so the v0.3
measurements still apply: 6.4% of alerts were false on one unseen day, and one likely copy that
v0.2 found was missed.

Needs Python 3.12 or newer. There is no live model yet; agent answers are recorded.
