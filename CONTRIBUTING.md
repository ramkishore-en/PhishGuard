# Contributing to PhishGuard

Thank you for considering a contribution.

## Before you start

1. Open an issue describing the bug, security concern, or feature.
2. For substantial changes, discuss the proposed approach before coding.
3. Never include real credentials, API keys, private URLs, or personal data in issues, commits, or test fixtures.

## Development setup

```bash
git clone https://github.com/ramkishore-en/PhishGuard.git
cd PhishGuard
python -m venv .venv
# Activate the environment for your operating system.
python -m pip install -r requirements.txt
```

## Tests

Run the test suite before submitting changes:

```bash
python -m unittest discover -s tests -v
```

Add or update tests for behavior changes. Do not weaken a security test just to make a change pass.

## Pull requests

- Use a focused branch and a descriptive commit message.
- Explain what changed, why it changed, and how it was tested.
- Include screenshots for user-interface changes.
- Keep documentation and examples in sync with code.
- Do not claim model accuracy or detection guarantees beyond the measured evaluation results.

## Security reports

Please do not publish exploitable vulnerabilities or sensitive information in a public issue. Contact the repository maintainer privately through the security contact listed on the GitHub profile, if available.
