# CI integration

## GitHub Actions

Create `.github/workflows/ci.yml` in your repository with:

```yaml
name: CI
on:
  push:
    branches: [main]
  pull_request:
jobs:
  test-and-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - name: Run tests
        run: python -m unittest discover -s tests -v
      - name: Scan prompts and docs (gate on high)
        run: |
          pip install .
          llm-security-scanner examples/safe_prompt.txt --context prompt
```

In a consuming project, point the scan step at your prompt templates,
knowledge-base documents, and fixtures instead, e.g.:

```bash
llm-security-scanner prompts/ --context prompt --fail-on high
llm-security-scanner knowledge_base/ --context document --baseline .llm-scan-baseline.json
```

The scanner exits `1` when a finding is at or above `--fail-on`, which fails
the job. Use `--format json --output report.json` and upload the report as a
build artifact if you want findings preserved per run.
