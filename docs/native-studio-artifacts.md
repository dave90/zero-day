# Native actor artifacts in Studio

Studio copies regular files from each bound native actor's `/work` and
`/evidence` mounts into the attack workspace while the run is active. The
visible path is `.native_artifacts/<studio-session-id>/<actor-id>/<mount>/...`.
The artifact API returns `actor_id` and `actor_source` (`work` or `evidence`),
and Workspace → Runs & snapshots shows these files with those labels.
Runs & snapshots hides raw Chromium profile files by default and offers a toggle
to show them. The files remain in the artifact inventory and sealed history.

The source walk does not follow symlinks or include the frozen `/work/pentest.md`.
It accepts at most 2,000 files, 5,000 entries, 16 directory levels, 128 MiB per
file, and 512 MiB of retained copies per Studio session. The service syncs
periodically and once more before sealing, so sealed history remains readable
after the private native run directory is removed. A later Studio session gets
its own artifact path and history snapshot.

After a Studio restart, the service first fences that run against late worker
starts and verifies Docker cleanup. It then replays committed native journal
rows, copies the final actor files, and seals the interrupted run before
allowing its attack to start again or be deleted. If cleanup or recovery cannot
be verified, the session stays in `stopping` and a later request can retry it.
