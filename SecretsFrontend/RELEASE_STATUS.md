# Native Secrets — current release status

Current branch release **5.4.16 build 38** on **migration/legacy-sec-replacement**. This is the native-only replacement preserving the original module GUID, SEC prefix and installed instance IDs.

The native vault is in production use. Supplied four-node reports record completed setup; the later Heartbeat Overview reports Production system, Vault ready, three synchronized connections and full Magic access. Production labels derive from the saved local unfrozen application-write grant, not audit certification. Production121, Heartbeat and Test Hermitage migration were owner-confirmed. Hermitage's native participation is observed; its final unchanged-SEC application acceptance is not separately recorded.

## Build 38 · 26 December 2026

This documentation release covers the behavior through 5.4.15 build 37. See [chapters 6, 16 and 26](OPERATING_GUIDE.md) for selecting a source, checking vault capacity and diagnosing mismatches.

- Build 37 places an 18 px control to the left of each masked source path. The whole row is selectable and at least 44 px tall. The selected row is highlighted.
- Build 36 warns before passkey approval when named source and destination fields differ. Intentional aliases remain possible. Check the complete path even when names match.
- Builds 32–35 added approved 8 MiB expansion across the four installations. Build 34 fixed rejection of peer and backup decoder bounds. All four local approvals were verified on 26 December. At full capacity, 6 MiB is available for ordinary writes and 2 MiB is reserved.
- The reference review tests cover matching and mixed field names. Source and duplicate selection passed at 320, 568 and 1200 px. These tests cover the controls, not a full recovery exercise.

## Build 25: secret references

References can target a value, array or branch in the Global or Local tree. Application reads resolve current values in Symcon under the caller's existing scope. The editor supports source selection, dependency links, masked branch previews, moves, consolidation, and conversion into an independent copy. Global references wait for authenticated peer compatibility. Encrypted backup and Local recovery preserve the graph. Deployment requires updating all Global peers before creating references.

## Build 23: mandatory strict peer HTTPS

After the owner corrected the served certificate chains and reported strict cURL success on all four servers, native peer delivery and emergency reads always require certificate chain and hostname verification. Existing saved pin exceptions are interpreted as strict, including emergency capsules; new exceptions are rejected. The chain-verification checkbox and fingerprint dialog have been removed. No re-pairing or per-connection approval is required. Update all four installations. Validated YE1/YE2 issuer completion, native HTTPS listener recognition, generous transport timeouts and compact passkey authorization are retained. The isolated certificate-observation diagnostic still sends no HTTP or secrets and grants no trust.

Regression coverage includes old stored exceptions, primary/Magic failover, emergency reads, rejection of new pin requests and removal of browser controls. Real loopback TLS checks require valid chains, roots, names and dates even with old pin metadata. These automated checks do not constitute a new live deployment test.

## Build 22: automatic completion for YE1 and YE2

For servers that present only a Let's Encrypt YE1 or YE2 leaf, the module completes the chain and verifies it against the configured trust roots. Leave certificate chain verification enabled. No fingerprint exception is available from build 23.

## Build 20: compact authorization

Protected scripts/pages using existing login-URL APIs open the separate approximately 6 KiB **Confirm access** view instead of the approximately 256 KiB administration page. Valid full sessions return after one read-only check without extending expiry; fresh sign-in automatically invokes WebAuthn and returns after challenge/verification. A single Continue button handles gesture-required browsers and cancellation. The view requests no hierarchy, mesh or dashboard data. Same-origin HTTPS, full-Magic restrictions, replay, expiry, revocation and cancellation checks remain. Direct administration still opens the full page. The 8 November canonical `/hook/portal` navigation from build 19 is retained.

## Implemented

- Shared writable Global across approved peers, private Local, explicit concurrent-version resolution and asynchronous replication.
- Passkey administration, one-use outputs, exact approvals, additional-key enrollment, session fencing and conditional hardware enforcement.
- Guided pairing and Mailbox one-button mesh completion, restricted protected mesh authority, direct local approvals and queued GitHub support reports.
- Full separately enrolled Magic browser access, approved primary/backup peer routes and reciprocal Global-only emergency reads.
- Symcon-side freshness/readiness/color evaluation; remote age-only allowance 15–30 minutes; real failures reported promptly; browser only renders the evaluation.
- Current complete HEALTH verification can satisfy wizard sharing checks despite an older missing receipt; delivery failures and pending sharing still block readiness.
- Explicit local production SEC write approval in Mailbox and Automation access, independent read/bulk/protected-page permissions and native scoped APIs.
- Encrypted snapshot/marker storage, complete encrypted backups, conflict-preserving Local recovery, current-authority retention, atomic verified receipt compaction and bounded recovery allowance.
- Module-owned versioned configuration export/read-only validation, separate from secret-value recovery.
- Local-only rotating OAuth refresh credentials with exact-intent/captured-result/quarantine controls.
- Native Symcon HTTPS recognition without standard PHP flags, including NAT/Docker and IPv4-mapped tcp6 sockets, with strict peer TLS and validated YE1 and YE2 issuer completion.

## Executed evidence

Build 23 local verification on 27 November 2026: the complete native-runtime suite (PHP 8.4.28), real loopback HTTPS certificate suite and all browser regression fixtures passed. The TLS suite confirms that saved pins cannot bypass root, hostname, expiry or chain validation. Native tests cover strict emergency reads from old capsules and primary/Magic failover. No live module installation was changed by these tests.

For the earlier pinned build-16 runtime commit, hosted runs [frontend/backend](https://github.com/fisart/SymconSecrets/actions/runs/42390333793), [Portal navigation](https://github.com/fisart/SymconSecrets/actions/runs/42390333815) and [Native production acceptance](https://github.com/fisart/SymconSecrets/actions/runs/42390333817) passed. Tests cover supplied crypto with no database drivers, bounded memory, synthetic WebAuthn, encrypted recovery/faults, four-node sharing and protected browser behavior. Fifty focused listener checks include five actual dual-stack loopback sockets. This does not claim a physical key, external saved-file restore or real primary-outage login.

## Open work and qualification

1. Monitor outcome retention separately from byte capacity. Compaction keeps up to 512 receipts and requires verified recovery material.
2. Record per-installation automated production checks and critical SEC/native/HTML consumer tests.
3. Restore a separately saved encrypted backup/key on an isolated installation and record fresh Magic login during primary unavailability.
4. Perform physical-key/provider-specific acceptance only where those optional features are used; close the final audit with exact-version evidence.

Standalone cannot independently detect a consistent rollback of all trusted files. File/directory synchronization does not certify physical power-loss durability. Global replication is not quorum/linearizable latest-value access. See the [operating and recovery manual](OPERATING_GUIDE.md) and [audit disposition](../.docs/security-remediation.md).

Earlier chronological checkpoints are preserved as [history](../.docs/history/secrets-release-status-through-2026-11-06.md), not current operating instructions. Documentation completion does not grant permissions, migrate values or change infrastructure.
