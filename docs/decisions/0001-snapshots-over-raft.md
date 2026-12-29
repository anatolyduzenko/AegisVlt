# 0001: Encrypted snapshots instead of embedded Raft

Date: 2026-12-18. Status: accepted, not built yet. Today every fetch reads Postgres directly.

## Context

CI jobs fetch their secrets when they start. If the secrets manager is down at that moment, deployments fail, including the one that might fix the outage. Postgres is the part most likely to be unavailable for a while: during a failover, an upgrade or a network problem.

The goal is that running servers keep answering while Postgres is down.

## Options

**A. Stateless servers that query Postgres on every fetch.** This is the simplest, and it is always up to date. Jobs stall until Postgres is back, so availability depends entirely on how Postgres is run.

**B. Postgres, plus an encrypted snapshot in the memory of each server.** Servers copy all changes from Postgres and answer from their copy. Fetches survive a database outage. The copy can be out of date, and servers cannot record their audit log in the database during the outage.

**C. Embedded Raft, without a database.** Servers replicate the data among themselves. There is nothing else to run, which is best for self-hosting. Most of the work goes into operating a cluster: membership, disk snapshots, upgrades and recovery after losing the majority.

## Decision

Option B.

It meets the goal with parts that are well understood, and Postgres stays the only place where data is written. Option C solves a larger problem than this project has, and would leave little time for the security work that it is about. Option A is built first, because B needs all of it, and it gives something to compare with.

## Cost

- **Revoked access can live on.** Normally a change reaches every server within seconds. A server that is cut off from Postgres does not hear about it, and may allow what was revoked until its snapshot is too old. The planned limit is 15 minutes, after which it stops answering. A shorter limit is safer, and survives only shorter outages.
- **Writes still need Postgres.** During an outage nothing can be changed, including access.
- **A server that restarts during an outage has no snapshot**, and cannot answer until Postgres is back.
- **The audit log needs a disk.** Each server has to record a fetch locally before it answers, and send the record to Postgres later.
- **More memory and more code** than option A. The snapshot stays encrypted in memory, but the master key is in the same process, so this protects against accidents and not against someone who can read the server's memory.
