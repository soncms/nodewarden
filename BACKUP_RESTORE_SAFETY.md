# Restoring an instance

Prefer restoring to a new isolated instance (a **new D1 database and separate R2 bucket or KV namespace**), validating the restored users, vault items, and attachment downloads, then switching traffic. Keep the old instance and its backups until that validation is complete. Never point the recovery instance at the live bucket.

For an in-place replacement, first arrange a maintenance window: stop client writes and other administrative jobs, disable schedules, and take independent recoverable copies of **both** D1 and object storage. Deploy the same restore-gate-aware version to all entry points before allowing imports. The import gate serializes imports, not ordinary vault writes, old deployments, or external bucket operations. The database swap does not create a distributed transaction with R2/KV. Backup export's snapshot covers D1, not object storage.

Replacement deletes and repopulates the whitelist of backed-up data. Not all server state is backed up; deleting user rows can also cascade to dependent data such as Sends and device/session records. Do not use an in-place restore to merge vaults or assume that excluded data will be preserved.

## What this version protects

- One local or remote restore at a time can own the D1 gate. Another import cannot drop or populate the active import's shadow tables.
- A fresh-only restore checks for vault/send data again **inside** the final D1 batch. If it appeared while staging, the batch fails instead of clearing the new data.
- When an incoming attachment would reuse a live D1 attachment key, matching ciphertext can be reused without rewriting it. A changed, unreadable, or skipped incoming blob at a live key fails the replacement. Restore that backup to a new isolated instance instead. Existing live bytes are not rolled back from a copy.
- After an unsuccessful restore, brand-new uploaded objects with no committed DB reference may remain. Do not bulk-delete the bucket or infer an object's safety to delete from its age. After a successful replacement, deliberately excluded items may be removed; review the selected backup's attachment scope first.

## Account deletion and file cleanup

Admin deletion queues attachment and File Send keys in `pending_blob_deletes` in the same D1 batch that removes the account. A failed batch leaves the files untouched. A `204` indicates completion. A `202` means the account is deleted and file cleanup is still pending. Do not repeat the account deletion. The existing five-minute cron retries up to 32 files per invocation. Keep the original storage binding in place until its queue drains. Inspect the backlog with `SELECT backend, attempts, COUNT(*) FROM pending_blob_deletes GROUP BY backend, attempts`.

The queue stays local and is excluded from backup archives. Cleanup shares the restore gate and checks for live references before deleting files, including keys reused by a restore. Jobs left after a failed acknowledgement are safe to retry. The gate owner records `account-cleanup` or `restore`. If a Worker stops abruptly while holding the gate, follow the recovery steps below. Do not clear pending jobs manually.

## If an interrupted restore or cleanup appears stuck

The gate deliberately **does not expire**: a slow or suspended job must not be evicted while it could still write to shared staging tables or attachment keys. An old timestamp is not proof that the owner stopped.

1. Keep the site in maintenance, stop new imports and schedules, and verify the previous Worker/DO job is no longer executing or retrying (including requests on other deployments using the same database). If uncertain, don't clear the gate; recover into a separate instance instead.
2. Take a recovery snapshot and inspect the exact instance and the single D1 config row with key `backup.restore.active.v1`. Its value identifies the job and start time. Check the actual vault and attachment state; a lost response does not prove the final swap failed.
3. **Only if the owner is definitively stopped**, an operator may clear exactly that one row using both the exact key and its observed value as conditions. Do not clear unrelated config or drop live tables. The next properly authorized import will clean its staging tables. Re-enable traffic only after validation.

## Future work for arbitrary in-place replacement

To replace different ciphertext at an existing logical attachment ID without a maintenance conflict, introduce a versioned physical object key referenced by D1. Roll out backward-compatible reads of legacy keys first. Stage new bytes under unique keys; atomically commit their references with the restored D1 metadata; leave the prior generation readable until the commit is verified. Cover direct downloads, attachments API, backup export, deletion, orphan/sweeper recovery, pre-existing backups and rollback. Validate with real-provider staging and injected failures before retiring the legacy reads. This migration is not implemented by the import gate.

## Remote jobs and retention

Before publishing a remote ZIP, NodeWarden streams each referenced attachment from S3 or WebDAV and counts its bytes, including attachments reused from the incremental index. A missing object, read failure, or size mismatch stops publication and retention cleanup. After upload, NodeWarden compares the ZIP byte for byte with the export. Budget for one download per attachment and one ZIP download per successful backup. Attachment length checks cannot detect same-size corruption. Periodically restore to an isolated instance and open representative attachments.

Retention counts unique NodeWarden ZIPs at the destination root only. If the newest verified ZIP is not yet in the provider listing, pruning is deferred until a later verified backup; incomplete S3 pagination fails cleanup rather than authorizing deletion. A scheduler invocation tries each due destination once and reports partial failures. Other cron invocations can retry a failed destination within the same schedule window.

Remote archive reads are bounded by the 64 MiB restore limit even without an accurate Content-Length. Attachment batches are bounded at 4 MiB and a single remote attachment at 100 MiB. A real missing attachment can still be reported as skipped when safe; authentication errors, provider outages and mismatched positive manifest sizes fail restore rather than being silently treated as missing. A limit is not a guarantee of available Worker memory: ZIP parsing and JSON decoding still need working space. Use HTTPS endpoints, restrict bucket/WebDAV access, protect the entire archive as sensitive vault data, and avoid plain HTTP even if your existing configuration permits it.
