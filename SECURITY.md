# Security

## Reporting a problem

Do not open an issue. Use "Report a vulnerability" under the Security tab of the repository. Describe the version, how an attacker starts, and what they gain. Do not include real mail, addresses or credentials.

You get an answer within seven days. We agree with you on a date for publication and name you if you want.

## Supported versions

Before 1.0, only the newest release gets fixes.

## What it protects, and what it does not

[docs/threat-model.md](docs/threat-model.md) lists the threats, the control for each and the test that proves it. In short, Mailculvert does not protect against:

- **somebody who has the key directory.** They can read stored mail and credentials, and forge audit entries. Keep it on its own volume, and out of ordinary backups.
- **somebody who can write to the database.** They can give themselves a role. Use TLS with a verified certificate for an external database, and a user that only the gateway has.
- **an administrator of the instance.** Their actions are in the audit trail, and are not prevented.
- **your providers.** They see every message that you send through them.

## Checking a release

Images and archives are signed without a stored key, by the release workflow of this repository:

```sh
cosign verify docker.io/<namespace>/mailculvert:<version> \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github.com/<owner>/mailculvert/\.github/workflows/release\.yml@'
```

Each image carries an SBOM and a statement of how it was built. No release has been published yet, so this workflow has not run for real.
