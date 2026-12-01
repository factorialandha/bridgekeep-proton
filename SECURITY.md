# Security policy

Bridgekeep holds the keys to a mailbox, so security reports are very welcome.

## Reporting a vulnerability

Please report vulnerabilities privately, through GitHub's private
vulnerability reporting:

1. Open the repository's **Security** tab.
2. Choose **Report a vulnerability**.
3. Describe the problem, the version or commit you tested, and the steps to
   reproduce it.

Don't open a public issue, pull request or discussion for a vulnerability
until a fix is released.

You can expect an acknowledgement within a week. We'll keep you updated while
we work on a fix, and credit you in the release notes unless you'd rather not
be named.

## What's in scope

- The `bridgekeep` command and its setup, update and rollback steps
- The container images built from this repository (Bridge, the analyzer and
  the portal), and how hosts verify and pull them
- The admin portal, the sign-in broker and the analyzer's mail proxy
- Anything that exposes mail, the Bridge password, API keys, the Discord
  webhook or other secrets, or that lets one container do more than its job

## Out of scope

- Vulnerabilities in Proton Mail Bridge itself. Report those to Proton
  directly. If Bridgekeep's packaging makes one worse, that's in scope here.
- Problems that need root on the host, or a host without the recommended
  full-disk encryption.
- Exposing the portal to the internet against the documentation's advice.

## Supported versions

Only the latest commit on `main` is supported. Fixes land on `preview` first
and then on `main`; update with `git pull && ./bridgekeep setup`
(on Proxmox, run the install command again).
