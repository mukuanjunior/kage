# Responsible use

Kage is built for authorized Android security research: your own
apps, or engagements you're contracted and authorized for. It is not
intended, and should not be used, against any app or system you don't
have explicit permission to test.

## If your research involves a third-party product

The methodology in this toolkit (process/watcher detection, syscall
interception, trace diffing, cross-layer correlation) is meant to be
taught and shared generically. A specific finding against a **named,
third-party product's current detection logic** is a different kind of
disclosure:

- Check your engagement's confidentiality and disclosure terms before
  publishing anything specific enough to reproduce a bypass against a
  real product.
- Where the finding affects a commercial RASP/security vendor, prefer
  coordinated disclosure to the vendor before any public write-up.
- Avoid publishing reverse-engineered internals (class names, specific
  check locations, obfuscated symbol names) of a real, named
  application — even your own test findings are enough to fingerprint
  the target for anyone reading closely.

## Reporting an issue with this project

If you find a bug or a safety issue in Kage itself (e.g. a module that
behaves more destructively than documented), please open an issue or
reach out directly rather than a public proof-of-concept against a
live target.
