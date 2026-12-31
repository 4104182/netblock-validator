# Changelog

## Unreleased

- Compare new, existing and resolved duplicate rules in Python, CLI reports and the browser demo (#5).
- Try the hosts file workflow in `examples/hosts-pull-request.yml` to validate changes against a pull request’s base commit (#4).

## 0.1.0 · 2026-12-28

- Check plain domains, hosts aliases, Adblock domain rules and exceptions, and Shadowrocket reject rules.
- Identify public suffixes, protected services, duplicate entries and contradictory exceptions offline.
- Compare two releases by net size change and the percentage of original block names removed.
- Expose the same checks through Python, a CLI with text and JSON reports, and a GitHub composite action.
