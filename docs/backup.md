# Backups, restore and master keys

## What a backup holds

One file with everything in the critical store: accounts, credentials, members, queue, history, quota, audit trail, and the encrypted bodies, whether they are files or rows. The file is encrypted and authenticated as a whole, and begins with a manifest. It is written while mail flows, from one moment of the database.

It does not hold the master keys, the metrics database, the logs or the TLS certificate.

**A backup without the keys is worthless.** Export the keys after the first start and after each `keys add`, and keep the export away from the backups:

```
mailculvert keys export /somewhere/safe/keys.export --passphrase-file FILE
```

The export opens only with its passphrase, which must have at least 12 characters. Without `--passphrase-file` the passphrase is read from standard input.

## Making backups

The gateway makes a backup every 24 hours and keeps 7. Change both, or start one now, under **Data and recovery** in the dashboard. The page shows the last good backup and its age, whether the latest one failed, and whether one is overdue.

The files go to `backup_dir`, which is `backups` in the data directory. Point it at another disk, or copy the files away: a backup on the disk that fails is lost too. Only the configuration sets the directory.

```
mailculvert backup create [--directory DIR]
mailculvert backup verify FILE
```

`create` works while the gateway runs. Retention does not remove its files, so they also keep what was erased since ([privacy.md](privacy.md)). `verify` reads the whole file, checks every part of it, and changes nothing.

## Restoring on a clean host

1. Install the gateway, and do not start it. Make sure that the old one never starts again: both would send the same mail.
2. `mailculvert keys import keys.export --passphrase-file FILE`
3. Name an empty database in the configuration: SQLite, PostgreSQL or MySQL. It need not be the kind that the backup came from.
4. `mailculvert restore FILE`
5. Start the gateway.

The command reads the whole file before it writes. A changed byte, a missing end or a wrong key stops it before the database is touched. It never overwrites an installation. An interrupted restore can be started again.

### What to decide afterwards

**Unfinished mail.** Mail that waited at the time of the backup may have been sent since, and nobody can tell. So the restore pauses all of it, and says how many messages that are. Under **Data and recovery** in the dashboard, release or cancel them together. Releasing sends again what was sent after the backup. Messages that an operator had paused, and messages with an unknown outcome, keep that state.

**Limits.** What was sent since the backup is not in the counts, so a provider may refuse mail that the gateway believes to be free. The same page can mark the current window of every limit as used. Sending then goes on with the next window.

**What was undone.** The backup knows nothing of what came after it:

- Credentials, grants and service account tokens that were revoked since then work again. Revoke them once more.
- Everybody has to sign in again.
- Mail that was accepted since then is not in the gateway, nor are its idempotency keys. An application that repeats such a request sends a new message.

## Replacing a master key

The gateway keeps running.

1. `keys add` makes a new version that is not used yet. Export the keys now. With several gateways, copy the new key file into each key directory.
2. `keys activate VERSION` seals everything new under it. It refuses until every running gateway has reported the version, which takes up to 15 seconds.
3. The gateways wrap all stored data again under the new version, in small steps. `keys list` or the dashboard shows what is left. After an interruption they go on where they were, because each value names its key.
4. Restart every gateway. One that has sealed something under the old version may still do so.
5. Retire the old version in the dashboard, or with `keys retire VERSION` while no gateway runs.

Retiring destroys the key. What remains verifies old audit entries and opens nothing. It is refused while a value still needs the key, while a gateway has used it since it started, and while the database of an earlier move is kept.

**Backups made under a retired key open only with an export that has it.** The list shows how many backup files need each version. Keep the old export for as long as you keep those files.

`keys wrap` does step 3 from the command line, when no gateway runs.
