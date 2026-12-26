# Members, sign-in and recovery

How people and programs get into Mailculvert, what they may do there, and how an administrator gets back in.

## Before you start

Set `public_url` (`MAILCULVERT_PUBLIC_URL`) to the address of the dashboard as browsers see it, for example `https://mail.example.com`. Invitation links, sign-in through a provider and passkeys use it.

Passkeys belong to the name in that address. They need a name, not an IP address, and HTTPS unless the name is `localhost`. **After you change the name, no existing passkey works.** If passkeys are the only way in, use recovery (below).

## Members

- **Invite.** An invitation is for one address, one role and one place: the instance, a workspace, a project or an environment. The link is shown once. Mailculvert does not send it, so pass it on yourself. It works once, for seven days, and only while the person who sent it may still give that role.
- **Somebody with an account** signs in and then opens the link. The account must have the invited address.
- **Grants** can have an end. They stop at that moment, also in open dashboards.
- **Disable** ends all sessions and keeps the account. **Remove** takes the grants in one place, and the account when none is left.
- **Custom roles** are sets of permissions. You can only put into a role, or give to somebody, what you hold yourself without an end.

Mailculvert refuses to remove, disable or demote the last super administrator, and to take away that person's last way to sign in. Keep two.

## Second factor

Members set up an authenticator app or a passkey in their own account. The first one comes with ten recovery codes, shown once. Each works once in place of the second factor. A new set replaces the old one.

You can require a second factor for the instance or for one workspace. Members without one can still sign in, but have no rights there until they set one up. Set up your own first.

A sign-in that fails never says which part was wrong.

A passkey also signs in without a password. It counts as both factors.

## Sign-in through your identity provider

Mailculvert supports OpenID Connect with the authorization code flow.

1. At the provider, register a web client. If it asks for a redirect address already, give any page of the dashboard for now.
2. In the settings, add the provider with its issuer, client ID and client secret.
3. Open **Edit** next to the new provider. Register the redirect address shown there at the provider, and remove any other:

```
<public_url>/sign-in/oidc/<ID of the provider>
```

Every provider has its own address. Never register the address of one at another: the difference is what stops one provider from passing on an answer meant for another.

The issuer must be exactly what the provider writes, including a trailing slash. Your provider must sign ID tokens with an asymmetric algorithm, such as RS256 or ES256.

- **Who gets in.** Members who linked their account while signed in, people with an invitation, and people whose address is in one of the listed domains and verified by the provider. Without a domain, only the first two.
- **An equal address links nothing.** A member who already has an account must sign in and link it. Otherwise anybody who can choose their address at the provider could take over that account.
- **Groups.** A rule gives a role to everybody from this provider, or to one group. The rules are read again with each sign-in, and what they give ends with the session. So a person who leaves a group loses the role when the session ends, after 12 hours unless the settings say otherwise; end their sessions by disabling them if that is too late.
- **Second factor.** Members who have one here are asked for it, unless you say that this provider checks one itself.
- **A provider that does not answer** is asked again after 30 seconds. More than 30 failed attempts from one network within 15 minutes are refused until that time is over.
- **A provider in your own network** needs the permission for internal destinations.

Password sign-in can be turned off when a super administrator has a passkey or a linked account.

## Service accounts

A service account is for programs that use the management API, for example for deployments. It has grants like a member, and tokens instead of a password. Send a token as `Authorization: Bearer`.

- Every token has an end, at most 366 days away, and can be limited to networks. Several can be valid at once: create the new one, change the program, revoke the old one.
- With a builtin role, a service account cannot manage members, roles or settings. If it must, give it a custom role with exactly that permission.
- The list shows when each token was last used.

To send mail, a program needs an API or SMTP credential of a project instead.

## Changing the secret of a credential

**Rotate** gives an API or SMTP credential a new secret. Its rules, limits and history stay. The old secret works during the overlap you choose, at most 30 days. Use an overlap of 0 when the secret leaked.

`GET /api/v1/credentials/expiring` lists what ends soon.

## Recovery

When no super administrator can sign in, run this on the host:

```
docker compose exec mailculvert mailculvert recover-admin ann@example.com
```

The server can keep running. The command prints a code to this terminal only. Enter it within 15 minutes at `<public_url>/recovery` with a new password.

- The address must belong to an existing, enabled super administrator. If none is left, the command makes a new one with the address you give.
- The command ends that person's sessions at once. Using the code sets the password, removes authenticator app, passkeys, recovery codes and linked providers, and turns password sign-in on.
- Both steps are in the audit trail. If you find one that nobody can explain, somebody has access to the host.

Nobody can request such a code over the network. Whoever can run commands in the container and read its key volume can become administrator, so protect both.
