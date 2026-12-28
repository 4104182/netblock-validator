# Contributing to NetBlock Validator

A useful first contribution is a small example that shows a wrong result. If you can also fix it, include the example as a regression test.

## Run locally

Use Python 3.11 or newer from the repository root. The validator and tests need only the standard library.

```sh
python -m netblock_validator examples/clean.txt --baseline examples/baseline.txt --strict
python -m unittest discover -s tests -v
```

## Choose a case

| Area | What makes a helpful test |
| --- | --- |
| Parser | Show a supported rule and a similar malformed line. For a new format, explain how to handle ambiguous or unsupported syntax. |
| Protected domains | Show a match and a near miss. Try `login.example.test` and `otherlogin.example.test` to catch accidental substring matches. |
| Unexpected shrinkage | Supply a small baseline and candidate. Show the counts and expected decision at the threshold and just beyond it. |

Use invented names under `.test`. Keep all input local and synthetic. Leave out real blocklists, browsing history, credentials and machine-specific paths. Keep validation offline and free of telemetry.

## Send a pull request

Keep the change focused on one problem. Describe the previous and new behavior, add tests for changed logic, and update the [README](README.md) if a command or result changes. Include the commands you ran and disclose any checks you skipped.

For a suspected vulnerability, follow [the private reporting instructions](SECURITY.md).
