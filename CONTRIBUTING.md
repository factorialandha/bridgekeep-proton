# Contributing to Bridgekeep

Thanks for helping. Bug reports, fixes and documentation improvements are all
welcome.

## Before you start

- **Security problems:** don't open an issue. Follow [SECURITY.md](SECURITY.md).
- **Bugs and ideas:** open an issue first using one of the templates, so we
  can agree on the approach before you spend time on code.
- **Never paste secrets** in issues, pull requests or logs: no Bridge or
  Proton passwords, API keys, Discord webhook URLs, email addresses, mail
  content, hostnames or IP addresses. `./bridgekeep doctor` output is usually
  safe, but read it before you share it.

## Branches

- `preview` is where changes land first. Open pull requests against `preview`.
- `main` is the stable branch that users install. Changes move from `preview`
  to `main` once they've been tested.

## Running the checks

| Command | What it checks |
|---|---|
| `make lint` | shellcheck and hadolint |
| `make build` then `make test` | Builds the Bridge image and smoke-tests it (no Proton account needed) |
| `make analyzer-test` | The analyzer's unit tests |
| `make portal-test` | The portal's tests |

[docs/testing.md](docs/testing.md) covers end-to-end testing with a real
Proton account.

CI runs on a self-hosted runner from [ci/pipeline.yml](ci/pipeline.yml), not
GitHub Actions, so it may not run automatically on pull requests from forks.
A maintainer will run it before merging.

## Guidelines

- Keep each pull request to one change, and explain why in the description.
- Write documentation for people running Bridgekeep at home: plain words,
  commands they can copy, and what to do when something fails.
- Keep the security model: each part in its own container with its own user,
  no new capabilities, and secrets outside the code folder.
- New settings must be configurable from the admin portal. Users shouldn't
  need to edit files or open a shell in a container.

## Licence

Bridgekeep is licensed under GPL-3.0-or-later. By contributing, you agree
that your contribution is licensed under the same terms.
