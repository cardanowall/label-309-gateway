# Changelog

All notable changes to the Label 309 gateway are documented here. The format
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). The gateway is
distributed as source and as a container image; its version is independent of
the Label 309 SDK and CLI packages.

## [Unreleased]

## [0.2.0] - 2026-12-26

Upgrade if your gateway can be reached from the internet: one request, one
record on the chain or one transfer from a stranger could stop 0.1.3 or one of
its wallets. The rest of the release is about what lies between a quote and a
settled transaction. It changes the configuration, the database and what some
requests need, hence the new minor version: a configuration written for 0.1.3
needs an edit, and there is no way back without a backup.

- **Money.** A publish is refunded only once none of its transactions can land
  any more, and a crash, a reorg or a silent provider no longer loses a paid
  record or publishes it twice. The margin on storage is charged for the bytes
  that were stored, not for the size a client had announced. The charge for a
  stored upload is final.
- **Uploads.** Files over 4 GiB can be stored. An upload that was cut off is
  finished or paid back without an operator, and uploads can no longer fill the
  disk.
- **Records feed.** The index holds the records that the chain holds, also after
  a rollback or an outage of a provider.
- **Wallets and storage credit.** A burst of publishes waits instead of failing,
  small change is merged instead of piling up, and the storage credit is counted
  at the provider's price.
- **For operators.** `gateway admin` lists the transactions that do not land and
  the uploads that are not stored, and ends them. The root credential is rotated
  in two steps, so a lost answer locks nobody out.
- **For integrators.** Issuing and managing keys takes the new scope
  `keys:manage`, a ledger adjustment needs a `ref`, and the control plane
  refuses what it does not understand instead of ignoring it.

### Upgrading from 0.1.3

Read the list to the end before you stop anything. The commands are those of the
deployment in `deploy/`; elsewhere, use what does the same.

1. **Pin the image.** A deployment that follows `latest` gets this version with its
   next pull. Name `0.1.3` in the compose file until you are ready, and `0.2.0` then.
2. **Edit the configuration.** 0.2.0 stops at the first key it does not know and names
   it, before it touches the database. From a configuration made after the example of
   0.1.3, remove these three:
   - `ada_usd_micros` in `[http]`
   - `ar_usd_per_byte_femto` in `[storage]`
   - `staging_dir` in `[storage]`: every upload is received in `durable_staging_dir`,
     which has to be writable

   With `[http]` there must now be an `[fx]` section for live rates. A test network may
   have `[static_rates]` with the first two keys instead; mainnet refuses that. A
   schedule such as `0/15` is written `*/15`.
   Three new keys of `[storage]` have defaults you may want to change:
   `min_free_disk_bytes` (5 GiB: with less free, uploads are answered with a 503),
   `max_staged_bytes_per_account` (64 GiB) and `upload_idle_timeout_secs` (120).

3. **Stop every instance of 0.1.3, then back up the database.** Nothing may write to it
   between the backup and the upgrade.

   ```sh
   docker compose stop gateway
   docker compose exec -T postgres pg_dump -U gateway -Fc gateway > gateway-0.1.3.dump
   ```

   Keep the volume with `durable_staging_dir` as it is: uploads under way are on it. The
   keyring needs no change. The compose file in `deploy/` now mounts the database volume at
   `/var/lib/postgresql`, since Postgres 18 refuses the path it had. If you had already
   moved it to get the database started, keep the mount your data is in.

4. **Start 0.2.0.** It applies the migrations `0002` to `0037` before it serves. Open
   quotes, unfinished uploads and publishes under way carry on.
5. **Give the first minutes their time.**
   - Uploads, and quotes with content beyond the free window, may answer 503 until the
     storage credit has been read for the first time, on the next run of
     `winc_refresh_schedule` (five minutes at most by default).
   - The outputs of the wallets are looked at once more, so the first publishes may wait
     for up to 15 minutes.
   - The chain is read again from the start of the index. Records that 0.1.3 had passed
     over appear in the feed below newer ones, so a client that keeps a copy of the feed
     should read it once more when that is done.
6. **Issue new credentials where they are needed.** An account token or an API key made by
   0.1.3 does not have `keys:manage`. Whoever issues, lists, relabels or revokes the keys
   of an account needs a credential with it.

**There is no way back through the schema.** 0.1.3 does not start on a migrated database
(`migration 2 was previously applied but is missing in the resolved migrations`). To
return to it, stop 0.2.0, restore the backup into an empty database and start 0.1.3 with
the old configuration. What was published, uploaded or credited since the backup is then
missing from the ledger, though it happened on the chain and at the storage provider.

What to look at in your own code and automation:

- `POST /control/v1/accounts/{account_id}/ledger-adjustment` and
  `gateway admin account fund` need a `ref`.
- `rotate-root` no longer revokes the old root. Follow it with `rotate-root-commit`,
  presenting the new one.
- `gateway keyring remove` needs `--yes` in a script.
- A field or a query parameter that the control plane does not know is an error. So is an
  unknown flag of `gateway admin`.
- A repeated registration of a wallet or a storage source, and a repeated grant, answers
  200, no longer 201.
- Budgets of requests a minute are now what they say. They used to let twice as many
  through, so raise `rate_limit_per_min` of a key, or `anon_rate_limit_per_min` in
  `[http]`, for clients that need that rate.
- An upload repeated under an `Idempotency-Key` that 0.1.3 had already answered gets a 409
  until the 24 hours of the key are over.
- Webhooks: `storage_refund_intent` is gone, and subscriptions to it are moved to
  `storage_credit_low`, `storage_credit_drift` and `storage_upload_stuck`. A record that
  fails for good is always announced as `cardano_submission_failed`.
- Quotes: `storage_usd_micros` is charged by the uploads, `network_usd_micros` plus
  `service_usd_micros` by the publish. For several files send `file_sizes`.

### Security

- A deeply nested record can no longer stop the process. The CBOR readers of the
  SDK the gateway builds on recursed without a bound, and an exhausted stack
  aborts the whole server: a publish request could cause it, and so could any
  label-309 transaction the scanner read, on every restart. Nesting is now
  bounded, and a record longer than the largest a quote can cover (14,500 bytes)
  is refused with a 422 before it is decoded.
- One quote request can no longer exhaust the memory of the process. Pricing
  builds a transaction of the requested length, and `POST /api/v1/poe/quote`
  passed on any `record_bytes` up to 4 GiB before it was compared with a limit.
  A length over 14,500 bytes is now refused with a 422 before pricing. It used
  to be a 503, which told the client to retry a request that could never
  succeed.
- A deeply nested value under label 309 can no longer stop the record index of a
  gateway that reads the chain through Koios. The JSON parser refused the whole
  answer because of it, so the scan stood in front of that transaction for good,
  and publishing one costs a network fee. The value is now skipped.
- A transfer from a stranger can no longer stop a wallet's publishes. The
  address is public, and an output holding a native token or a reference script
  could be taken for a plain one: the Koios request did not ask for those
  fields, and an answer that leaves them empty read as "carries none". A publish
  that spent such an output was refused by the node and refunded, and so was the
  next. An output is now used only when Koios shows that it carries nothing but
  ADA; the others stay at the address untouched. The address is read in pages
  whose size does not depend on what the outputs carry, so neither one heavy
  output nor more than the 1,000 that Koios lists at once hides the wallet's
  own.
- The Arweave data-item signer moves to `rsa` 0.10, whose private-key operations
  run in constant time. This closes RUSTSEC-2023-0071 (the "Marvin" timing side
  channel), the advisory the audit configuration used to carry as an accepted
  risk. Signatures are unchanged on the wire: RSA-PSS over SHA-256 with the
  478-byte salt Arweave tooling uses, with the private-key operation blinded. A
  wallet key generated by either version loads in the other.
- Dependency updates close published advisories in the TLS root store
  (`webpki-roots`, `webpki-root-certs`), QUIC (`quinn-proto`, `quinn-udp`), the
  async runtime (`tokio`), URL parsing (`url`), JSON (`serde_json`), `rustix`
  and `ctutils`, and move `pin-project-lite` off a yanked release.
- The `last_error` of a delivery is a short reason (`timeout`,
  `connection-failed`, `blocked-ip-range` and so on). It held the text of the
  error, and with it the address that the host name leads to inside the network
  of the operator. That text is in the log now.
- The log says why a webhook delivery failed without the URL of the endpoint,
  which can carry a secret.

### Added

- An operator can deal with a transaction that does not land.
  `gateway admin chain stuck` (`GET /control/v1/chain/transactions/stuck`) lists
  them, and `gateway admin chain replace <attempt_id>`
  (`POST /control/v1/chain/transactions/{attempt_id}/replace`) publishes the
  same record by another transaction, of which at most one can land. Until now
  such a publish stayed charged and its input reserved with no way out, and the
  alert went nowhere; it is now logged. See `docs/operators.md`, section 8.3.
- An operator can see the uploads that are neither stored nor given up on, and
  end one: `gateway admin storage unsettled`
  (`GET /control/v1/storage/uploads/unsettled`) and
  `gateway admin storage close <attempt_id>`
  (`POST /control/v1/storage/uploads/{attempt_id}/close`). Closing returns what
  was held to the account. An upload that is being sent cannot be closed. See
  `docs/operators.md`, section 8.4.
- `POST /control/v1/accounts` takes an optional `idempotency_key`, scoped to the
  calling operator. The first create with a key returns 201; every later create
  with the same key returns that same account as a 200, with its current status,
  instead of minting another. An integrator that retries after a lost response,
  or crashes between the gateway's commit and storing the returned id, now
  converges on one account rather than leaving empty orphans. A create without a
  key mints a fresh account as before; `gateway admin account create` takes the
  key as an optional argument.
- `POST /api/v1/poe/quote` takes the size of each file (`file_sizes`). Every
  file has the free window for itself when it is uploaded, but a quote knew only
  the total and subtracted one window from it, so a publish of several files was
  quoted too high.
- `GET /api/v1/poe/uploads/attempts/{attempt_id}` tells when the gateway will
  send the content again (`next_send_at`), so a client knows how long to stay
  away from an upload the provider gave no clear answer to.
- `GET /control/v1/scopes` lists the scopes a key or an account token can be
  issued with, those of a vendor included.
- The lists of the control plane can be read to their end: every page has
  `has_more` and a `next_cursor` to pass on as `cursor`. A list used to stop at
  500 rows without a word, and the account, key, wallet and funding-source
  tables of the operator console at 200. The deliveries of a webhook endpoint
  are read the same way on both planes, and `state=failed` shows the
  dead-lettered ones alone. The health of the webhook endpoints now comes newest
  endpoint first; `gateway admin webhook health` and the console sort it worst
  first, as before.
- `GET /api/v1/account/ledger` shows what an upload debit is made of, as it does
  for a publish: `storage_usd_micros` (new), `service_usd_micros` and
  `margin_pct`.

### Changed

- **Breaking:** the config names where the rates of a quote come from: `[fx]`
  for the live ones, or the new `[static_rates]` (`ada_usd_micros`,
  `ar_usd_per_byte_femto`) for fixed numbers, which mainnet refuses.
  `ada_usd_micros` in `[http]` and `ar_usd_per_byte_femto` in `[storage]` are
  gone. Without an `[fx]` section the gateway used to price at those two on any
  network and to report them as current.
- **Breaking:** a key the gateway does not know stops it at boot. A misspelled
  one was ignored and its default stayed in force; `[FX]` for `[fx]` was enough
  to price mainnet at the fixed numbers.
- **Breaking:** `staging_dir` in `[storage]` is gone, and one directory,
  `durable_staging_dir`, serves every upload. `staging_dir` was read from the
  configuration and never used: uploads in a single call went to the system's
  temporary directory, outside the volume meant for them. The gateway does not
  start when it cannot write to the directory. What a crash leaves in it is
  removed within the hour.
- **Breaking:** schedules are parsed more strictly. A step after a single number
  (`0/15`), an empty list entry and a day or month name run together with other
  characters used to be accepted, and now stop the start with an error that
  names the expression; write `*/15`. The shipped defaults are unaffected.
- **Breaking:** a credential of an account needs the new `keys:manage` scope to
  issue an account token or an API key and to list, relabel, or revoke the
  account's keys, and `account:read` to read its usage. The scopes of the
  credential were not looked at: a token for reading the balance could revoke
  every key of the account, and an hour-long token could issue a key that
  nothing ends but its own revocation. An API key with these scopes can now do
  the same for its own account, where it used to be refused. A key says which
  credential it was issued with (`issued_by`), so the keys that a leaked token
  issued can be found.
- **Breaking:** an operator root credential is rotated in two steps.
  `rotate-root` mints a successor and leaves the old root live; the successor
  revokes it with the new `rotate-root-commit`
  (`POST /operator/root/rotate/commit`). The one step there was revoked the old
  root in the same answer that carried the new secret, so an answer lost on the
  way locked everybody out of the control plane for good. The answer to a
  rotation names the root that is to be replaced in `takes_over_from` in place
  of `revoked_credential_id`. The new `gateway operator reset-root` mints a root
  for an operator who holds none any more.
- **Breaking:** `POST /control/v1/accounts/{account_id}/ledger-adjustment`
  requires a `ref`, and so does `gateway admin account fund`. Without one, a
  call repeated after a lost answer moved the balance a second time. The audit
  log now keeps the `ref`.
- **Breaking:** a control-plane request is refused when it has a field, or a
  parameter or value in its query, that the gateway does not understand. A
  misspelled field was dropped, and the request carried out without it; a
  misspelled filter gave an unfiltered list. A change takes no query at all. The
  same goes for the webhook subscriptions of the data plane. Every such refusal
  is a problem document with the code `invalid-body` (400) or
  `validation-failed` (422); it used to be plain text.
- The margin on storage is charged by the upload, not by the publish. A publish
  took it from the size its quote was asked for, which nothing compared with
  what was uploaded: a quote for no content and then five gigabytes paid none.
  An upload now charges the storage of the bytes it stored plus the account's
  margin on it, and a publish charges the network fee plus the margin on that. A
  quote still shows the whole price, and its parts say who charges them:
  `storage_usd_micros` is what the uploads are forecast to charge,
  `network_usd_micros` plus `service_usd_micros` is what the publish charges. A
  publish that fails for good gives back what it took, so the margin on storage
  is no longer part of that refund. Quotes that are open during the upgrade are
  converted and charge no margin twice.
- The charge for an upload is final. The daily maintenance gave it back when no
  record had referred to the upload for seven days, although the bytes stay on
  Arweave and the operator has paid for them; the account could then still
  publish them for nothing. The event `storage_refund_intent` is gone with it. A
  webhook subscription that named it is moved to the three alerts that were
  delivered under that name.
- An upload request is received whole before any file of it is stored. One that
  turned out malformed, or named an unknown `target`, after its first files
  answered 400 although those files were stored and charged. Its
  `Idempotency-Key` is now bound to the files, by content, type and order: other
  files under a used key are a 409 `idempotency-key-conflict`. Such a request
  was answered with what had become of the first files. A key that was used
  before the upgrade is such a conflict until its 24 hours are over.
- A credential, or a client address, gets its budget of requests a minute and no
  more in the long run. The burst of twice the budget was granted every minute,
  so the limit in force was double the one configured. `Retry-After` on a 429
  now says when the request will be admitted, and a batch of records larger than
  the whole budget is admitted once nothing of it is owed. An operator whose
  clients need the double rate raises the `rate_limit_per_min` of their keys, or
  `anon_rate_limit_per_min` for anonymous reads.
- A batch of records is parsed only for a caller with a valid credential. The
  publish requests no longer describe a `signatures` member: it was accepted and
  had no effect, since the signatures of a record are in the record.
- A page of `GET /api/v1/records` is never longer than `limit`. The first one
  also carried every record of the caller that was on its way to the chain,
  however many there were; these are now paged like the rest, ahead of the
  index.
- Publishing, the record feed and the scan no longer read the whole history of
  an account or of the gateway to find the few records that are under way.
- `gateway keyring remove` asks for a confirmation, or for `--yes` where there
  is no terminal: the key is gone for good, and with it whatever is left at its
  address.
- Registering a wallet or a storage source that is registered already, and
  issuing a grant that is issued already, answers `200` instead of `201`. The
  body is the same.
- The control plane has four database connections of its own, so that a busy
  data plane does not keep the operator waiting. The gateway opens 36 at most.
  In `pg_stat_activity` the two show as `gateway data` and `gateway control`
  instead of `gateway http`.
- An Arweave wallet key whose two primes are not each at most half the modulus
  width (2048 bits for a 4096-bit key) is refused when the keyring is unlocked
  or edited. Keys generated by the gateway and by standard Arweave wallets have
  balanced primes and load as before.
- The price feeds are read at their own addresses only: an answer that redirects
  somewhere else is a failure of the feed.
- `docs/operators.md` has a section on upgrades: an older version does not start
  on a database that a newer one has migrated. The example in `deploy/README.md`
  hands the root token over by name, so that it no longer shows in the list of
  processes.
- Adopt the `cardanowall` Label 309 SDK 0.13.0: the exact crates.io pin the
  public source resolves, and the version the conformance suite drives the
  gateway's wire shape against, together with `@cardanowall/sdk-ts` 0.13.0.
- The keyring is read and written with version 0.13 of the `age` crate. The file
  format is the same: a keyring written before opens as it is, and one written
  now opens in the earlier release too.
- The container image is built by a named version of the Rust compiler instead
  of the newest one at the time.

### Fixed

#### Publishing

- A paid publish can no longer be lost to a crash. If the process died, or the
  database failed, on the last try to send a record before its transaction was
  recorded, the record stayed `submitting` for good, with no refund and no
  alert. The recovery sweep now gives such a record a new try, and refunds it
  after an hour.
- A record can no longer be left `submitting` forever by a crash between noting
  that its transaction was sent and noting it on the record: the two are one
  write, and a transaction found on chain confirms its record either way. When
  the original wins over its replacement, the record now rides the original, so
  a later reorg reopens the record instead of leaving it `confirmed` by a
  transaction that is gone.
- A record whose transaction is being replaced is neither lost, nor published
  twice, nor refunded while one of its transactions can still land. When a
  replacement after a reorg could not be made, the record was refunded although
  the original could still confirm, and the account got both the publish and the
  money; or it stayed without any transaction for good. The record now goes back
  to its original, which is sent on, and the operator is told
  (`chain.attempt.replacement-failed`). A replacement now conflicts with every
  earlier transaction of the record that can still land, and is always a
  transaction of its own: when the old input could pay for it alone, it came out
  as the same transaction again, and nothing went out.
- A refusal by a node ends a transaction only when no other copy of it can be
  under way. Every send is now counted, before it is made, and one that no
  provider took does not count. A worker that had lost its job in the middle of
  a send could take the refusal it got for proof that the transaction was dead,
  when another worker had sent it in the meantime, and the record was published
  twice or refunded. A transaction that has been given up is not sent any more.
- A transaction that may have reached a node is not given up. When the answer to
  the first send was lost and a node refused the next copy, the gateway took the
  transaction for dead after half an hour, although it can wait in a mempool for
  longer: the record was published a second time or refunded, and both
  transactions could land. Such a transaction now counts as sent, and only a
  settled transaction that spends an input of it ends it. One that landed
  unannounced is found even while the providers take no new transactions.
- A transaction that may still land is no longer given up because the node
  refused to take it a second time. The node also refuses a transaction it
  already has. The half hour after which such a refusal counts as proof now runs
  from the last send that could have delivered a copy, not from when the
  transaction was made.
- A transaction that a node took and that does not land is sent again, after ten
  minutes at first and less and less often later, down to once an hour. Nodes
  drop transactions from their mempools (on a restart, or when the pool is
  full), and until now only an operator could notice. It still shows up as stuck
  after half an hour. Transactions that keep failing to be sent no longer hold
  up the others when there are more than 500 of them.
- A publish the node refuses is built again on another input. One refusal used
  to refund the customer at once, and the refused input, most often one already
  spent, went straight back to the wallet for the next publish to fail on. The
  input is now set aside until Koios says whether it is spent, the wallet and
  the fee parameters are checked again, and the record is refunded only after
  the fourth refusal, about ten minutes later.
- A burst of publishes queues instead of failing. A record that found every
  wallet busy or empty used up one of its five attempts, so it was refused and
  refunded after about two minutes: from a batch of 50 on one wallet, many were.
  Such a record now waits without using up attempts, takes any wallet that is
  free, and is refunded only after an hour. The operator is warned after ten
  minutes.
- When a transaction settles, every other one of the wallet that spends the same
  input is closed, and its publish refunded, not only the one it replaced. A
  publish that lost its input that way used to wait for the operator.
- What follows from a dead transaction is settled as a whole. A publish built on
  its change can never land either and is now refunded. An input it shares with a transaction that can still land stays
  reserved, and its record goes back to such a transaction if it has one,
  instead of being left with none. When the settled transaction that proved it
  dead is itself rolled back, it is watched again. Change that was leased during
  a rollback no longer returns to the pool as spendable, and the list of inputs
  of a settled transaction is corrected when the chain shows that one of them
  was never spent.
- A publish whose transaction another record already rides ends in an error and
  is retried. It was taken for one already sent, and the record stayed
  `submitting`.
- A transaction refused by a node that is still of the era before a hard fork,
  or that could not be reached, is sent again. It counted as invalid, and its
  record was refunded.
- A record that failed for good and was refunded can be published again.
  Publishing the same bytes returned the failed record for ever.
- A publish is no longer confirmed by arithmetic alone. Once a transaction had
  been seen in a block, the gateway counted its confirmations from that height
  without asking again, so a transaction whose block was replaced while the
  gateway was down came back as `confirmed`, webhook included, though it was not
  on chain. Each confirmation now rests on what the provider reports at that
  moment.
- An unclear answer about a transaction is no longer taken for its absence. When
  one endpoint of a provider lagged behind the other, or left a transaction out,
  a confirmed publish could be rolled back and sent again, an operator told that
  a transaction was gone, and a record waiting for confirmations dropped from
  the index for good. Koios answers zero for a transaction in the newest block,
  and that was read as absence too. The gateway now tells "on chain", "not on
  chain" and "not known" apart, and acts only on the first two.
- A transaction counts as settled only when its block is as deep as its count of
  confirmations says. The two come from separate requests, and a reorg between
  them could settle a transaction in the newest block. The records index
  likewise waits for a record that a reorg moved to a new block. One
  confirmation pass runs at a time across all replicas, and a rollback that has
  to wait for its wallet is no longer dropped when the transaction's old block
  leaves the watched window meanwhile.
- When a reorg takes a transaction off the chain, the gateway stops counting on
  it altogether. Its change output stayed available to the next publish, which
  the node then refused, and a record that had not been settled yet kept showing
  the block it was no longer in.
- A record whose transaction dropped out of its block no longer goes on showing
  that block, and a transaction that moved to another block is indexed there
  even while the job for the first one is waiting.
- A transaction lost to a reorg after its automatic replacements are used up is
  now alerted and listed by `gateway admin chain stuck`. It used to wait in
  silence.
- Publishes keep confirming once the ledger holds 500 settled transactions. Each
  confirm pass took the 500 oldest landed transactions, settled ones included,
  and settled ones never leave that set: from the 501st on, a new record stayed
  `submitted` for good, its change never became spendable, and a reorg right
  after settlement went unnoticed. Settled transactions no longer count against
  the batch, and the batches that watch the mempool take turns, so 500
  transactions that never land cannot hide a newer one or its stuck alert
  either.
- A confirmation that has yielded to a wallet's publishes too many times really
  waits for its turn. The bounded wait it switches to had never worked: the
  database refused the statement that sets the limit, so while a wallet stayed
  busy its change was not released.
- A transaction whose acknowledgement was lost is found on chain even while the
  providers accept no transactions. It was looked up only when a node refused to
  take it again, so an outage of the submit endpoint kept a published record
  from being confirmed.
- A provider that keeps failing on one transaction no longer stops the
  confirmation of all the others looked up with it. The transaction it fails on
  is asked of the second provider; the answers for the rest stand.
- The alert that a stuck transaction is not to be found is raised once, not
  every twenty seconds for as long as the transaction is stuck. An alert that
  could not be written is raised on the next pass instead of being lost.
- A record shows the hash, block, fee and inputs of one and the same
  transaction. While it was being replaced it could show the hash of the
  replacement with the block and the confirmations of the original. A failed
  record is no longer shown in a block.
- The upgrade settles records an earlier version left behind: those still shown
  as under way although their transaction had long settled, and those that lost
  track of it.
- A record that fails because the node refuses its transaction, or because a
  replacement cannot be built, is announced as `cardano_submission_failed`, as
  every other submission that fails for good. It was a `poe_status_changed`.

#### Wallets

- A wallet no longer loses its funds to small change. Every publish returns a
  little less than it spent, and change that fell below the band was never spent
  again: with the default band about two thirds of the deposited ADA ended up in
  such outputs. The gateway now merges them into outputs a publish can spend, by
  a transaction to the wallet's own address, and `gateway admin wallet list`
  (`GET /control/v1/wallets`) shows what the wallet holds, how much of it is
  ready, and what the regrouping has cost. A draining wallet is no longer
  regrouped after a node refuses one of its transactions.
- An incomplete answer from Koios no longer takes outputs away from a wallet. An
  output missing from one listing of the address was marked spent for good, so a
  provider behind the tip, a rolled-back block or an address with more than
  1,000 outputs shrank the wallet until publishes stopped. An output is now
  retired only when Koios says by name that it is spent, and one retired by
  mistake returns to use once the chain lists it unspent.
- The wallet pool believes the chain in three more cases. An output first listed
  with a wrong value takes the right one from the next listing, where it used to
  make every transaction that spent it unbalanced. An output the journal of a
  long settled transaction names, but its body did not spend, returns to the
  pool. And an answer about outputs nobody asked about is ignored.
- The remainder of a grooming split is held back until the split has settled,
  like its other outputs. The wallet used to take it for a fresh deposit as soon
  as it was listed and spend it, and a rollback of the split then took the
  publish down with it.
- A split of the wallet's funds that was refused when it was sent again is no
  longer written off while it can land. It lets go of its inputs after half an
  hour, and is watched on. The same split can be made again once the chain has
  cleared the inputs.
- With wallet keys spread over several instances, a publish goes to a wallet the
  instance can sign for. The best stocked wallet used to be tried first even
  without its key, and after five attempts the publish was refunded.
- Draining a wallet is final from the moment the call returns: no worker that
  picked the wallet earlier can still start a new transaction from it. A
  transaction already under way is finished.
- A draining wallet is retired only when none of its transactions may still
  land, and its address is followed until then. Funds sent to it so that a stuck
  transaction can be replaced went unnoticed before, and the replacement waited
  forever.
- A transaction recorded but not yet sent is sent even if its wallet is set to
  draining in between.
- Outputs tracked before the gateway checked them for tokens are checked before
  they are offered again. The first publishes after the upgrade may wait for the
  next grooming pass, up to fifteen minutes.
- Registering a wallet for another network than the one the gateway publishes on
  is refused. A `preview` wallet on a `preprod` deployment was accepted and
  never used.

#### Chain providers and the records feed

- The record index holds what is on the chain, and all of it. The scan read
  blocks up to the tip and kept the young records aside until they had their
  confirmations. That store was limited and dropped the oldest, so in a busy
  hour records were lost for good, and everything it held came into the feed
  below records that readers had already seen and moved on from. The scan now
  reads only blocks that have their confirmations, whole blocks at a time, and
  is alone in writing the index, so the feed grows at its end.
- The index takes a record from the transaction that carries it, not from a
  provider's listing of it. A listing shows the metadata as JSON, where text can
  look like the bytes of a record; when the two differed, a genuine record was
  left out for good. The bytes of the transaction, which its hash vouches for,
  now decide. The row and its signers always come from the same reading, so
  nobody stays listed as the signer of a record that they did not sign.
- A rollback no longer takes records out of the feed until they are read again,
  or for good when a provider's list turned out short. The index is compared
  with the blocks as they are read, and a record leaves it only when the chain
  says that it is not there. A rollback deeper than 30 blocks is followed too;
  before, the records of the abandoned blocks stayed.
- The scan does not take a provider's failure for an empty stretch of the chain.
  A 404, a row it could not read or an instance that lagged behind could move it
  past records nobody had looked at. Each of them now sends the question to the
  other provider.
- A rollback while the fallback provider lists the transactions of the label no
  longer makes the scan miss one. The listing is read again.
- The upgrade reads the chain once more from its start, which brings back
  records that were passed over. They appear in `/api/v1/records` below newer
  ones.
- Only the chain scan changes the public record index. The confirmation loop
  deleted the row of a transaction it had found dead; if the two followed
  different forks at that moment, the record was gone from the feed for good.
- A pass of the chain scan that has lost its lock to another replica writes
  nothing. It could move the cursor back over blocks the other had read, or past
  blocks nobody had.
- A scan that gets nowhere for ten minutes logs one error, whatever stops it.
  When both providers failed it used to stay silent.
- A chain provider that answers and has stopped following the chain is not
  believed: when its newest block is more than ten minutes old, the other
  provider is asked. Before, the feed stood still, no alarm was raised and
  `/health` said that all was well.
- A chain provider that answers with a malformed body no longer blocks the other
  one from being asked. Koios failing to give the details of a transaction no
  longer discards what it said about the others, and a transaction one provider
  cannot tell about is looked up at the provider that has not answered yet,
  unless it is rate-limiting us.
- A provider that answers with bytes that are no CBOR counts as broken, and the
  record it was asked about is no longer taken out of the index.
- A provider response with a metadata chunk longer than the ledger allows fails
  over to the next provider whatever else the value holds. Beside an element of
  another type it passed as "not a record", and the scan moved past it for good.
- Koios and Blockfrost agree on what is a record: a text chunk that happens to
  be hexadecimal is text to both.
- An answer of Blockfrost about another transaction than the one asked for no
  longer confirms anything.
- A record signature whose protected header is not in canonical form is
  accepted, as the standard requires; the publish route used to refuse it and
  the scanner to skip the record.
- Every request to Koios is taken from the one configured budget and counted in
  `provider-usage`. Reading the outputs and balances of the wallets and the
  protocol parameters went past it.
- A chain provider that answered 429 is left alone for the whole pause also when
  it is the fallback, and the pause starts whatever the other provider is doing.
- `GET /records` and `GET /records/{tx_hash}` report an indexed record as
  `confirmed`. They reported `confirming` at any depth, so a client that waited
  for `confirmed` there waited for ever. The owner of a record that the index
  does not have yet reads it in both places with its block and its depth, and
  sees it once; it was missing between its first confirmation and the threshold,
  and could be listed twice after it.
- The owner of a record finds it by its hash and once in the feed at every
  moment: also while it reaches the index, when the index has passed its block
  without it, and when it was sent in more than one transaction. It could be
  answered with a 404, or listed twice.
- A records read refuses a filter that it does not apply: `recipient` with the
  documented `not-implemented`, and an unknown or malformed parameter, a `label`
  other than 309 and a cursor the gateway cannot have issued with
  `validation-failed`. A filter by recipient was ignored, and the caller got the
  whole feed as if it were the records sealed to that recipient. `sealed` now
  takes the documented `0` and `1` too.
- The answers of `GET /records` and `GET /records/{tx_hash}` tell a cache that
  they depend on `Authorization`, and the second that it depends on `Accept`, so
  a cache does not hand one reader what was made for another. The second serves
  JSON to an `Accept` header that rules CBOR out or prefers JSON. Both,
  `GET /records/count` and the event streams carry the `RateLimit-*` headers
  that the OpenAPI document promises.

#### Uploads

- A file over 4 GiB can be stored, and a large one no longer has to arrive in a
  single request within a fixed time. The Turbo service takes at most 4 GiB in
  one request, while the gateway accepts files of 10 GiB by default, so the
  larger ones were sent again and again and never stored. Anything over 32 MiB
  now goes in parts of 16 MiB, four at a time, and a part that breaks off is
  repeated on its own. The setting `upload_timeout_secs` no longer limits how
  long a send may take: it is how long a send may go without progress before it
  is given up on, and at least 10.
- Uploads can no longer fill the disk. Content lands on it before it is paid
  for, and nothing bounded that: an account without money could hold hundreds of
  gigabytes, and a full disk stops the uploads of everyone and the database next
  to it. New bytes are now refused with a `503` while they would leave less than
  `min_free_disk_bytes` free, one account may have at most
  `max_staged_bytes_per_account` in uploads under way (`429`), and an upload
  that sends nothing for `upload_idle_timeout_secs` is cut off. All three are
  new keys of `[storage]` with defaults; see `docs/operators.md`.
- A broken connection no longer stops an upload or strands its session. The
  gateway did the work inside the request, so a proxy that cut it after two
  minutes stopped the upload of any larger file, and the session then answered
  503 for a day. The work now goes on without the client, and asking again
  returns the outcome or the attempt to follow. When the process itself dies,
  the next `complete` takes the session over once that is certain, and the
  upload is taken up after its lease has lapsed instead of after 15 minutes.
- An upload the storage provider refuses is no longer sent again for ever with
  its charge held. Every answer of Turbo but a receipt and a 402 counted as
  "unknown", a 400 or a 413 about the content included. Such a refusal now ends
  the upload, even when the rest of the answer never arrives: the hold is
  returned and the caller gets the new `storage-rejected` (422). An item Turbo
  says it was sent before is stored, once Turbo confirms that it holds it.
- An upload that does not get through to the storage provider is given up on
  after ten sends, some five hours in, and the customer gets back what was held.
  It used to be sent again every minute for as long as the provider failed, with
  the money held all the time. The wait between two sends now grows from a
  minute to an hour.
- A resumable upload that the balance does not cover is refused when the session
  is created, with the 402 the API always promised, instead of after the last
  byte. If the balance falls short only at `/complete`, or the provider refuses
  the content, the session returns to `open` with every chunk in place; a
  missing balance is answered with that 402, `balance_usd_micros` and
  `required_usd_micros`. It used to delete the only copy of the content and
  answer 503 "retry complete" until the session expired.
- An upload can no longer be refunded while it is being stored. A request that
  found out late that its send had failed returned the money even when the
  recovery had taken the upload over and was sending it. The recovery, in turn,
  could take the content for lost while the request was still moving it into
  place, or when the staging disk could not be read.
- A large upload can no longer be paid for twice, or stored after it was
  refunded. Moving a file between disks has no time limit, and a recovery sweep
  could take the upload over in the meantime. The right to send is now confirmed
  again right before the bytes go out.
- A long upload is no longer sent twice at once. The claim on sending an upload
  to the provider had a fixed lifetime, so `reconcile_horizon_secs` and
  `upload_claim_lease_ttl_secs` both had to exceed `upload_timeout_secs`, and
  time for a large file could be had only by raising all three. The claim is now
  renewed for as long as the upload runs, and an upload that loses it stops. The
  recovery sweep leaves an upload alone while it is being sent.
  `upload_claim_lease_ttl_secs` defaults to 120 and says only how soon the
  upload of a dead process is picked up; the two settings must be at least 60
  and 30 seconds.
- Whether an interrupted upload reached Turbo is asked of Turbo itself. An
  Arweave gateway was asked, which knows nothing of an item it has not indexed
  yet, and any 2xx from it counted as proof of storage.
- An upload cut off by a crash, a pause or a slow disk is recovered with more
  care. Content that takes long to sync into place is no longer taken for lost
  and refunded in the meantime, one instance no longer takes the content away
  from the one that has taken the upload over, and an upload is asked for and
  sent only at the storage backend it was made to.
- One large file no longer keeps the other interrupted uploads waiting. They
  were sent one after another; now up to four are sent at a time.
- A customer learns of every upload that was accepted and did not end up stored.
  The `storage_upload_failed` event came only when the content had been lost,
  and not when the provider refused it later. Its `reason`, and that of an
  upload attempt, has two new values: `sends_exhausted` and
  `closed_by_operator`.
- An upload that stays unsettled is logged. The `storage.attempt.stuck` alert
  was an event nobody received, and a restart began the count anew.
- The only copy of a resumable upload can no longer be lost in a crash. Its file
  was renamed right after the upload had been reserved, and a crash in between
  left the file to nobody, so the janitor deleted it. The upload is now sent
  from the file as it is.
- An upload holds the lease on sending its content from the moment it is
  recorded. The lease was taken in a second step, and when the database failed
  in between, the staged file was deleted although the attempt existed: the
  client had to send the file again.
- An upload's content is on disk, not only in the page cache, before the storage
  provider is paid, so a power cut cannot leave a paid upload without the file
  that recovery sends again.
- What is stored under a SHA-256 is what has that SHA-256. A resumable upload
  was hashed first and signed after, and a chunk sent twice with different bytes
  could change the file in between. Both are now done on the same bytes, which
  also saves reading a large file twice.
- An upload session can no longer lose its file while it is being created. The
  janitor listed the live sessions first and the directory second, so a file
  made in between looked abandoned and was deleted; every chunk sent to it then
  failed. The janitors now ask about a file's owner after they have seen the
  file, and the owner is always recorded first.
- A copy into the staging directory cut short by a restart or by a client that
  hung up is removed. Such leftovers, up to the size of the file, used to stay
  for good.
- An upload the storage provider gave no clear answer to is reported as under
  way. It used to be answered with an error that asked for a retry, although the
  gateway finishes such an upload by itself and charges for it. The file's entry
  is now `accepted` with the id of the attempt to follow.
- `complete` on an upload session is repeatable by the session alone and ignores
  an `Idempotency-Key`. The key used to be bound to one session, so a client
  that derives it from the content, as the SDKs do, sent the whole file a second
  time only to get a 409.
- Only the request that completes a session decides how it ends. A second one in
  the meantime used to mark the session completed, and when the provider then
  refused the upload, the session could not be completed again.
- Opening a session for content that is already being stored no longer asks the
  account for its price a second time.
- A session whose upload has gone to storage can no longer be abandoned: the
  request gets a 422. It used to be answered with a 204, while the upload went
  on and was charged.
- Completing a resumable upload records the attempt that paid for the content
  from the receipt itself instead of reading it back in a second query, whose
  failure left the session unfinished for good. An upload whose stored receipt
  cannot be read is reported `accepted` against its attempt, never with a
  storage URI the receipt might contradict, and a session whose stored content
  has lost its receipt answers with an error.
- An upload whose content is stored is never answered with an empty `uri`. When
  the address cannot be found, the answer is a 500 that says so.
- An upload of bytes that another request has just stored is answered with their
  receipt before anything is reserved for it. A crash right after the
  reservation left it to the recovery pass, which paid the storage provider for
  the same bytes a second time.
- A file within the free window is stored through the same steps as any other.
  It used to hold a database connection for as long as the provider took, so a
  few slow uploads of small files left none for the rest of the gateway, and one
  that was interrupted was never finished. It now has an attempt, which the
  recovery sweep takes up; nothing is held or charged for it. A second upload of
  the same bytes while the first is under way is answered `accepted` with the id
  of that attempt instead of waiting for it.
- A `content_type` longer than 1024 characters, or with anything but printable
  ASCII in it, is refused with 422 before the content is sent. It was accepted
  for an upload session, and the upload failed with a 500 once all of the
  content had been sent. In `POST /poe/uploads` one that could not be parsed was
  silently replaced with `application/octet-stream`; it is now stored as it was
  sent.
- With `backend = "arlocal"` (development), content that the emulator finds too
  large is refused at once and its hold is released. The answer was taken for an
  outage, so the money was held and the upload sent again and again.

#### Storage credit and top-ups

- The Turbo credit is counted at the provider's price. The gateway took a byte
  for one winc, while a byte costs about ten thousand, so an upload that the
  credit could not pay for was accepted in full and refused by Turbo, and
  `storage.credit.drift` fired on ordinary uploads. The price is now read
  together with the balance, an upload whose price would bring the balance below
  `winc_safety_floor` is refused before any of it is stored, and the amount is
  corrected to the one Turbo names in the receipt. Uploads under way and the
  first reading of a balance no longer count as a drift.
- Uploads that arrive at once no longer spend the same storage credit. Each
  looked at the balance of the funding source before it reserved its share, so
  all of them could be accepted below the safety floor. One that finds too
  little left now gets `insufficient-storage-credit` and holds nothing.
- Until the first reconcile of a new funding source has read its credit and the
  price of storage, a quote and an upload beyond the free window answer 503.
  They answered 402 `insufficient-storage-credit`, as if the content were too
  large.
- A Turbo top-up is seen through to the credit without an operator. The
  background loop advanced only the top-ups the payment service had accepted,
  while the first registration is usually too early and leaves the top-up at
  `submitted`; and when the answer to the broadcast was lost, every retry sent
  the transfer again, was refused by a node that already had it, and never came
  to the registration. The loop now takes every unfinished top-up forward, on
  draining sources too, and asks the network about the transfer before sending
  it. A transfer that neither the network nor the payment service knows, and
  that is too old to be mined, ends as `expired`, a new status.
- A top-up whose transfer the payment service had accepted, and then lost, is
  followed up on the network again. It used to stay `registered` for good.
- A storage top-up is credited only when the payment service says so. An answer
  with an empty `creditedTransaction` next to the pending one was read as a
  credit, so the gateway counted on money that had not arrived. An answer that
  says nothing clear is asked for again.
- A storage top-up is counted once. One that showed in the balance at the
  payment service before the service had named or credited it was taken for a
  drift, with an alert, and then added again; one that was credited while the
  balance was being read could be taken back out until the next comparison.
- A top-up of a funding source that is on another backend than the one
  configured is refused before the transfer is signed.
- Rotating the Arweave key as the guide describes no longer stops every upload.
  The new source was registered with the id of a grant that still belonged to
  the old one, so draining the old source left uploads with none, free ones
  included, and a drained source cannot be made active again. The grants now
  move by a step of their own, `gateway admin storage source transfer`
  (`POST /control/v1/storage/sources/{source_id}/transfer`), without a moment in
  between and under the ids they have, and a source that uploads draw from
  cannot be drained. A gateway that is in that state already gets out of it by
  the same step. The guide is corrected.
- A storage grant that was not given is no longer reported as given. When
  another source serves the scope, the grant route answers 409 with
  `grant-held-by-another-source`, and a registration returns `grant_id` null and
  names the source in `serving_source_id`. A draining source can no longer be
  granted. `storage sources` shows how many live grants a source has.
- A storage source is charged nothing new from the moment it is drained. The
  source was chosen before the content arrived, so an upload that took hours, or
  a later file of a batch, was still charged to a source drained in between. The
  operator could not see it either when it was of another operator's account.
  The list of sources now shows `unsettled_uploads` for each, which is what to
  check before taking its key away.
- Granting a drained source again answers `source-not-active` also when it still
  holds a grant. It was reported as already granted, though no upload drew from
  it.
- A wallet or a storage source is not granted to more than was asked for. A
  request that names an account is refused unless its scope is `account`: a
  `scope_account_id` with `operator`, or without a `scope`, was dropped, and
  everyone in the wider scope could spend. Registering a storage source whose
  service grant another operator holds leaves nothing behind; the source stayed
  registered although the answer was an error.
- A source whose balance does not change is no longer shown as `stale`:
  `last_reconciled_at` is the time of the last comparison, not of the last
  correction.
- The alert about a storage credit that has moved unexpectedly is written
  together with the correction. A pass cut off between the two corrected the
  balance, and nobody was told.
- The alerts about storage reach the operator's webhook under their own names:
  `storage_credit_low`, `storage_credit_drift` and `storage_upload_stuck`. All
  three were delivered as `storage_refund_intent`, so a source that was running
  out of credit looked like a refund.
- The alert `storage_credit_low` is sent when the credit gets low and once a day
  while it stays so. It was sent with every reconcile pass, every five minutes.

#### Quotes and prices

- The storage cost of a quote is the sum of what its files take, each rounded up
  as the provider does, and it is exact. A quote could pass that one of its
  uploads was then refused for.
- A price feed that misplaces a digit no longer prices quotes. A price more than
  twice as high or less than half as high as the one before is reported to the
  operator and put off. It is taken once the snapshot is older than half of
  `[fx] max_fx_snapshot_age_seconds` and two readings in a row agree on it.
- Live rates no longer take a `[storage]` section, so a hash-only deployment can
  use them.
- A `margin_pct` in `[http]` that cannot be recorded as it is stops the gateway
  at start with an error that names it. It has to be from 0 up to 100,
  exclusive, with at most four fractional digits, like the margin of an account.
  A finer one was charged as configured and recorded rounded, and one of 100 or
  more made every quote fail.
- The check of the `[band]` at the start covers the largest record that is
  quoted (14,500 bytes) whatever `fee_shape_record_sizes` lists. It stopped at
  14,000.
- `GET /control/v1/pricing/fx` shows the rates of `[static_rates]` when quotes
  are priced from them, with `operator-config` as the source. It showed the last
  reading of the market, or none.

#### HTTP API

- Two different requests under one `Idempotency-Key` are no longer both carried
  out and charged. The key was looked at before the work and stored after it, so
  each found it free. It is now bound to its request first, and stays so while
  any copy of that request is worked on, once a part of it is done, and when the
  database did not say whether a record was written. The other request gets the
  409 it was meant to get. A key left behind by a crash is free again after 15
  minutes.
- A publish batch that was paid for in part keeps its idempotency key. When one
  record of a batch was published and another failed for lack of funds, the key
  was given back, and a different batch could be paid for under it. Now the same
  batch can be sent again after a top-up, and a different one gets a 409 until
  the quotes have expired.
- A passing failure is no longer remembered for a day under an
  `Idempotency-Key`. Only a missing balance or storage credit used to be exempt,
  so after a broken connection to the provider the same key kept answering with
  the same error. An upload batch is now stored under its key once nothing in it
  can change any more: every file is stored, or refused by the provider for its
  content.
- `GET /api/v1/account/balance` answers 503 `service-unavailable` when the
  balance cannot be read; it used to answer 200 with `"0"`, so a database
  timeout showed a customer an empty balance instead of an outage. `"0"` is now
  only the balance of an account with no ledger activity. The same holds for
  every other read that used to turn a failed query into a plausible answer: the
  single-record read is a 503 instead of a 404 when the index cannot be read,
  record reads are a 503 instead of reporting zero confirmations or serving an
  owner's record without its `account_id`, the publish routes are a 503 instead
  of reporting a `"0"` balance after a dedup, an upload whose settled charge
  cannot be read back is reported `accepted` against its attempt instead of with
  a zero charge, the attempt poll is a 503 instead of a committed outcome with
  an empty URI, and `/health` reports degraded when the chain tip cannot be
  read.
- A control-plane request that carries a body without a JSON `Content-Type` is a
  415 on every route whose body is optional. The body used to be dropped and the
  request handled as if it had none, so an account create could lose its
  `idempotency_key` that way and mint a second account. The create also refuses
  a field it does not know, a `null` key, and a key holding a NUL character,
  with a 422.
- A request that runs into the time limit, a path or a query that cannot be read
  and an upload that is not a form are answered with a problem document, like
  every other error. They got an empty 408 or plain text.
- An anonymous caller with an IPv6 network has one rate limit and not one for
  each of its addresses.
- `last_used_at` of an API key is filled in, to the hour. It was always empty,
  so a key in use could not be told from one that is not.
- The OpenAPI documents describe what is served. Checked against the answers of
  the test suite, both now declare every status, and every answer of the control
  plane has a schema. The data plane names the real events of the two streams
  (`poe_status_changed`, `cardano_submission_failed`, `balance_changed`,
  `storage_upload_failed`, `webhook_endpoint_disabled`) and the fields that were
  missing: `id`, `conformance_profile` and a null `tx_hash` of a record,
  `tip_block_height` of the feed, and `balance_after_usd_micros` of each record
  of a batch. The documents are now 1.1.0 for the data plane and 1.7.0 for the
  control plane.

#### Webhooks and event streams

- A client that reconnects to an event stream misses nothing. The `state` event
  that opens a stream carries the client's own position. It used to carry the
  newest id, so a client that was cut off before the replay came back with that
  id and skipped the events it had not been sent.
- An open event stream ends when the credential it was opened with is revoked or
  expires, or when the account is disabled. The credential was only looked at
  when the stream was opened, so it went on receiving events for as long as the
  client stayed connected.
- A webhook endpoint that does not answer no longer delays everybody else's. All
  endpoints shared two senders, each of which waited out one delivery after
  another, and an endpoint with a backlog held them for hours. Up to 16
  endpoints are now served side by side, at most four of one account or
  operator, each with one request at a time, and one that fails three times in a
  row is only probed until something gets through.
- Webhook events of a subject are prepared in their order. When many events were
  waiting, a later event of a record or an account could be prepared for
  delivery, and sent, before an earlier one.
- A webhook endpoint is disabled for having failed for 72 hours, counted from
  the first failure. It was counted from the last success, so an endpoint that
  had received nothing for a few days was disabled by the first delivery it
  missed, and again after its owner had activated it.
- A webhook secret that cannot be read stops the deliveries to its own endpoint
  only. It ended the whole pass, again and again, and nobody got their events.
  The log names the endpoint and the key, and when no instance has been able to
  sign for the endpoint for 72 hours, it is disabled with the reason
  `signing_unavailable`.
- A webhook delivery ends with the status of the answer, and an endpoint has 10
  seconds in all to give one. A receiver that answered 200 with more than 64 KiB
  was taken for one that had failed, and got the same event up to twelve times.
- A webhook that was given another URL starts clean. What the old URL still
  answered could use up the last attempt of an event before the new URL had seen
  it.
- The webhook subscriptions of an account, and of an operator, are limited to 20
  (`too-many-webhooks`), their URL to 2048 bytes and their label to 200
  characters. There was no limit, and each subscription gets its own copy of
  every event. The daily maintenance also deletes a subscription that its owner
  has deleted, once no delivery is left; the row used to stay for good.
- The `webhook_endpoint_disabled` event of an account says which endpoint was
  disabled and why, on the stream and in a webhook. It carried the balance of
  the account.
- Requests that write an event at the same time no longer wait for each other,
  and an event written while the webhook fan-out or delivery was about to end is
  not left to the schedule, up to a minute later.
- The operator guide said that a webhook is signed over `{timestamp}.{body}`. It
  is signed over `{id}.{timestamp}.{body}`, and a verifier written after the
  guide refused every delivery. The guide now has a worked example to check one
  against.

#### Control plane, `gateway admin` and the console

- The audit row of a change is written together with the change on every route
  of the control plane. For accounts, margins, wallets, funding sources,
  webhooks, and top-ups it was written afterwards, so a change could go through
  without one; a top-up is now written down before its transfer is sent. An
  audit row also names the credential the caller presented (`credential_id`),
  and `GET /control/v1/audit?credential_id=` lists what was done with it.
- The audit log keeps the origin of a webhook URL, not all of it. The path and
  the query often hold a token of the receiver, and nothing is ever deleted from
  the log. The rows for creating and changing a webhook have the field `origin`
  where they had `url`.
- Two revocations of the same key or token at the same time leave one audit row.
  Both were recorded as a change, and the second moved the time of the first.
- Two identical `ledger-clamp-debit` calls answer the same when they arrive
  together. The second was measured against what the first had left, and refused
  with a 422.
- A clamped debit whose `ref` already names an ordinary adjustment is refused.
  It answered with an amount that had not been debited.
- `gateway admin` refuses a flag or an argument that the command does not take.
  A mistyped flag was dropped, and the command carried out without it. An answer
  that broke off, or one without the secret that the command was to create, is
  an error; it used to print a dash and exit with success.
- The lists of `gateway admin` go on to the last page. They ended after the
  first 100 rows, and `webhook deliveries` after 50. `webhook deliveries` and
  `audit tail` print as many rows as they are asked for.
- The operator console can convert AR into upload credit again: it left out the
  `idempotency_key` that the call requires, and every conversion ended in a 422.
  It keeps the key until the outcome is known, so a second try never signs
  another transfer.
- The operator console keeps the name of a top-up until it is told that the
  top-up is recorded, so that trying again, after a reload or a request that
  took too long, continues the same transfer. It offers only sources that can be
  topped up, and shows all of the top-ups and webhook endpoints, not the first
  fifty or hundred.
- The operator console offers every scope of the deployment, and says that
  webhooks are switched off only when they are. It showed a fixed list of
  scopes, and took any 503 for webhooks that are not configured.
- The wallet balances of the operator console that were read in time are shown
  when a chain provider leaves another one without an answer. The time allowed
  for them was as long as a request may take, so all of them were lost.

#### Running the gateway

- The example compose file starts its database: Postgres 18 refuses a volume
  mounted at `/var/lib/postgresql/data`, so the gateway never came up either.
- Of several `operator bootstrap` runs that start together on an empty database,
  one provisions it. The others are refused as any second run is.
- `operator_token_ttl_secs` and `account_token_ttl_secs` are checked when the
  configuration is read. They must be between one second and ten years. A zero
  used to start the gateway, and every token mint then failed.
- `gateway keyring` commands that change the same keyring at the same time wait
  for each other. One of the new keys used to be lost, though its address had
  been printed.
- One connection listens for new jobs on behalf of every queue. Each of the 17
  queues held one of its own, which left the HTTP planes and all the jobs
  together with 15 of the 32 connections of the pool. A notification now wakes
  the queue that it is for and no other, and a listener that loses its
  connection gets another one; a queue whose listener could not connect at the
  start only polled until the next restart. The background plane and the HTTP
  planes have 16 connections each, so neither can leave the other without any.
- A database that is away for a moment no longer stops a job queue. When a claim
  failed while a long job of the same queue was running, the worker claimed
  nothing more until that job ended, and otherwise the whole process went down.
  It now goes on asking. A claim that fails half way also no longer spends an
  attempt of the jobs it did not hand out, and a runtime that is dropped no
  longer keeps the jobs it was running marked as alive, which kept every other
  instance from taking them.
- A slow job no longer holds up the others of its queue. The next jobs were
  taken only once every job of the previous batch had ended, so one webhook
  receiver that took its time delayed the deliveries to all the others. A job
  now takes one of the queue's slots for as long as it runs, and the rest go on
  through the others.
- A background job that hangs is given up on after an hour (a storage upload
  after a day). Its queue stood still until the next restart.
- A scheduled run is not lost when the process dies at its start. The mark that
  an occurrence has fired was committed before its job was queued, and nothing
  looked at it again. For the daily cleanup that meant a day without one.
- A schedule rarer than once a week is not fired again by every start.
- The daily and hourly maintenance does each of its steps even when another one
  fails, and the hourly one archives all ended jobs rather than 5,000 at most.
- Tables that take a row with each request no longer grow for good. The code
  that deletes lapsed idempotency keys and rate-limit counters was there and
  never called; the hourly maintenance now does that, and deletes quotes nobody
  spent 30 days after they lapsed and access tokens 7 days after they expired.
  The `quote_count` of an account's usage counts the quotes on record.
- Creating and dropping the monthly partitions of the event and job tables no
  longer stops every write to them while somebody reads the table for long, for
  instance `pg_dump`.
- A request that fails inside the gateway says why in its log, under the trace
  id its caller got. The data plane turned database, pricing and storage errors
  into a 5xx answer and dropped what they were. The answer in turn no longer
  carries internals of the operator, such as file paths and messages of the
  storage provider's client.
- A stop takes 30 seconds at most, counted from the signal, and a few more when
  a call hangs. An open event stream together with a job that hangs used to make
  it wait forever, and an open stream alone for the whole 30 seconds: the
  streams are now ended, and their clients reconnect. A second signal ends the
  process at once. The compose file in `deploy/` lets a stop take that long;
  Docker cut it off after 10 seconds.
- `GET /health` tells the version of the gateway. It told that of the engine,
  which is always 0.1.0.
- The conformance harness hands the published TypeScript SDK and the published
  CLI the gateway's data-plane base URL (host + `/api/v1`) instead of the bare
  host, the way the Rust leg already did. The published clients carry the API
  version in their configured base URL and append only bare resource suffixes,
  so both legs had 404ed every call since the version segment moved into the
  base URL. The CLI leg logs the binary version it drives.

## [0.1.3] - 2026-09-10

### Security

- `h2` 0.4.15 → 0.4.19 in the lockfile, closing an unbounded empty-DATA-frame
  denial of service (RUSTSEC-2026-0258). The crate sits under both the HTTP
  server that serves the data and control planes and the outbound client the
  chain and storage backends call, so the fix covers ingress and egress alike.
- `rust_decimal` 1.42.1 → 1.43.0, which drops the crate's `rkyv` 0.7 feature
  bridge and with it removes `rkyv` and its sixteen-crate subtree from the
  lockfile, closing RUSTSEC-2026-0235 (insufficient archive validation causing
  out-of-bounds reads on archives containing `Rc`/`Arc`). No feature this
  workspace enables ever activated that bridge, so the advisory was not
  reachable in a built binary; the bump removes the entry outright rather than
  leaving it to be argued away at every audit.
- `event-listener` 5.4.1 → 5.4.2 and `anyhow` 1.0.102 → 1.0.104 take the fixes
  for two soundness advisories (RUSTSEC-2026-0221, RUSTSEC-2026-0190), and
  `chacha20`, `der` and `spin` move off yanked releases. `cargo audit` is clean
  for the workspace.

## [0.1.2] - 2026-07-28

### Changed

- Adopt the `cardanowall` Label 309 SDK 0.12.0: the exact crates.io pin the
  public source resolves and the version the conformance suite drives the
  gateway's wire shape against. The SDK's additions in that release (streaming
  passphrase sealing and opening, the size estimator's explicit envelope
  shapes) are client-side surfaces the gateway does not call, so nothing in its
  behaviour, API, or schema changes.

### Security

- `quinn-proto` 0.11.14 → 0.11.16 in the lockfile, closing a denial-of-service
  advisory in the QUIC transport pulled in through the HTTP client stack.

## [0.1.1] - 2026-07-06

### Changed

- Adopt the `cardanowall` Label 309 SDK 0.11.0: the exact crates.io pin the
  public source resolves and the version the conformance suite drives the
  gateway's wire shape against. Picks up the SDK's multi-hash sealed prepare,
  passphrase two-phase publish, and `supersedes` / `uris` on the Merkle and
  content inputs. No gateway API or schema change; the wire shape the gateway
  produces and indexes is unchanged.

## [0.1.0] - 2026-07-03

First public release: the open-source backend of a Label 309 Proof-of-Existence
service. A single Rust binary plus Postgres that owns the whole publish pipeline
and the money, chain, and storage state behind it.

### Added

- **Publish pipeline** — quote, resumable content upload, and publish, with a
  two-phase quote/consume balance protocol so a publish is priced and debited
  atomically.
- **Cardano** — an in-tree transaction builder with fee estimation, plus submit,
  confirmation tracking, reorg handling, and automatic refund on permanent
  failure. Koios is the primary chain provider, with optional Blockfrost
  failover and support for a self-hosted Koios instance.
- **Arweave storage** — streamed, resumable content and ciphertext uploads
  through Turbo in production (or the ArLocal emulator in development), with a
  crash-recoverable reservation lifecycle and prepaid-credit reconciliation.
- **Records index** — a forward on-chain scan feeding an operator- and
  account-agnostic global records feed.
- **Balance ledger** — an append-only per-account journal with an
  overdraft-refused balance and a vendor-extensible adjustment-kind registry.
- **FX and pricing** — a live price-oracle refresh loop (keyless CoinPaprika by
  default, optional CoinGecko) that caches one snapshot per tick, with an
  operator-default margin and a per-account override. No hardcoded fallback rate.
- **HTTP planes** — a per-account data plane (`/api/v1`) authenticated with API
  keys, an operator-only control plane (`/control/v1`), a Standard-Webhooks
  lifecycle firehose, and a bundled static admin console at `/admin`. Each plane
  versions its OpenAPI contract independently.
- **Interactive API reference** — an interactive documentation page for each
  plane (`/api/v1/docs`, `/control/v1/docs`) that renders the plane's OpenAPI
  document. Served fully offline: the renderer is vendored into the binary, so a
  self-hosted deployment never reaches a third-party CDN.
- **Multi-tenancy** — an operator → account → credential model with scoped
  wallet and storage-funding grants, over a shared, tenant-agnostic records index.
- **Operator tooling** — an age-encrypted keyring holding every signing key, and
  `keyring`, `operator bootstrap`, `storage bootstrap`, and `admin` subcommands.
  The `admin` CLI gives full control-plane coverage — every `/control/v1/*` route
  (accounts, keys, credentials, wallets, storage sources and top-ups, margins,
  webhooks, pricing/FX, chain provider usage, and the audit log) is drivable
  without curl.
- **Operations** — a container image, an example single-host Docker Compose
  deployment, and optional error monitoring for any Sentry-compatible backend.

[Unreleased]: https://github.com/cardanowall/label-309-gateway/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/cardanowall/label-309-gateway/compare/v0.1.3...v0.2.0
[0.1.3]: https://github.com/cardanowall/label-309-gateway/compare/v0.1.2...v0.1.3
[0.1.2]: https://github.com/cardanowall/label-309-gateway/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/cardanowall/label-309-gateway/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/cardanowall/label-309-gateway/releases/tag/v0.1.0
