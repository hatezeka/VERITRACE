# Docker storage recovery assessment

P03.04 established Registry executable failure independently of Compose, including zero-byte archive reads for BusyBox and the musl loader, and repeated kernel read errors on loop1. P03.05 reused those findings. It did not repeat executable starts.

Windows is using Docker Desktop's WSL 2 backend. A read-only sysfs probe found the same backing-file basename for loop1 and loop2. The loop2 path classified under the Docker data-disk mount and its device is mounted as ISO9660 at /tmp/docker-desktop-root-ro. The observed loop1 path did not classify under the three checked prefixes. This corroborates a possible Docker Desktop system-media association. Neither identical backing inode nor a causal link to the unreadable Registry files was established. There is insufficient evidence to declare the entire data VHDX or physical drive corrupt, or to attribute the failure solely to a Registry layer.

A two-day filtered Windows System event query returned zero matching storage events for the selected providers and IDs. This is a limited observation and does not exclude disk failure. Current read-only Docker inventory works, which does not validate unpacked layers or backup readability. One shared build helper was already restarting. No cause for that state was investigated or inferred.

## Recovery decision

- Preserve the running Anvil, shared services and their data. Pause avoidable reads and blind startup retries.
- Obtain independent backup storage and application owner sign-off. Verify database-native and file-level backups before the shared maintenance action. The stopped-VM disk copy adds preservation but may contain the existing faults.
- After backup gates and explicit approval, follow the [maintenance package](MAINTENANCE_APPROVAL.md) for a controlled Docker Desktop stop/copy/start. Recheck kernel storage errors, Docker state and one bounded read-only executable probe. If storage remains degraded, preserve the backups and seek a supported Docker Desktop recovery path.
- Consider same-digest Registry recovery only if evidence isolates its local layer and separately approved scope covers removal or download. Check all references first. Persistent backend or host disk errors require a separate recovery decision.

[Docker's WSL 2 backup procedure](https://docs.docker.com/desktop/settings-and-maintenance/backup-and-restore/) · [Sanitized evidence](../../evidence/P03.00/P03.05_READ_ONLY.json)