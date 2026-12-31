# Changelog

## 0.2.0 · 2026-12-31

- Compare new, existing and resolved duplicate copies of each normalized rule in the CLI, Python API, GitHub Action and [browser demo](https://kswami3.github.io/netblock-validator/?example=duplicates#demo). Thanks to MakaBaka67 for [#5](https://github.com/Kswami3/netblock-validator/pull/5).
- The JSON comparison adds `duplicates_new`, `duplicates_existing` and `duplicates_resolved`. Counts include warnings omitted by the display limit. Strict mode still rejects any warning in either list.
- Validate hosts files against a pull request’s base commit with [the example workflow](https://github.com/Kswami3/netblock-validator/blob/v0.2.0/examples/hosts-pull-request.yml). Thanks to MarioZhang420 for [#4](https://github.com/Kswami3/netblock-validator/pull/4).

## 0.1.0 · 2026-12-28

- Check plain domains, hosts aliases, Adblock domain rules and exceptions, and Shadowrocket reject rules.
- Identify public suffixes, protected services, duplicate entries and contradictory exceptions offline.
- Compare two releases by net size change and the percentage of original block names removed.
- Expose the same checks through Python, a CLI with text and JSON reports, and a GitHub composite action.
