> Historical 4 MiB procedure for build 30. For the current 8 MiB workflow use [chapter 16](../../SecretsFrontend/OPERATING_GUIDE.md). Do not repeat the old PHP configuration change on an expanded installation.

# Hermitage Test vault expansion

Portal and the three other vaults require no change. This procedure targets
Hermitage VM 100, guest `symcon-hermitage`, container `Symcon-Test`, frontend
50365 and backend 18262. The guest helper changes only the active global
`memory_limit` from 64M to 128M. It does not restart a service.

## After merge and deployment approval

1. Verify the approved merged tree in fisart/SymconSecrets on
   `migration/legacy-sec-replacement`. Retain the previous release reference and
   a current complete encrypted backup from Hermitage Test. Store the recovery
   key separately. Keep both out of Git, command lines, logs and chat.
2. On VM 100 confirm the two data mounts, available memory and service window.
   Use the verified helper from this directory outside any installed module
   directory. Run `python3 php_memory.py` as the guest administrator. Review
   the Test-only preview and its SHA-256. Stop on any mismatch.
3. Run `python3 php_memory.py --apply <PREVIEW_SHA256>` with the reviewed digest.
   It verifies a private rollback copy alongside php.ini, atomically publishes
   the one-directive change and checks the file. Repeat the preview to confirm
   128M. Restart only Symcon-Test in the approved window for PHP to reread it.
   Verify Test identity, readiness and a runtime budget of 4,194,304 bytes in
   `SECB_GetNativeInfo(18262)` under `platform.maxPlainBytes`. The saved vault
   limit must still be unchanged. If the runtime budget is lower, stop.
4. Use only Symcon Module Control to update the installed library from GitHub.
   Verify version 5.4.8 build 30, both instance statuses 102 and the original
   vault capacity. Never modify installed files or Git metadata.
5. In the primary Hermitage Test administration page open **Encrypted backup**.
   Approve and download a new complete encrypted backup. Select the file and
   enter its separate recovery key in the page. Choose **Verify backup and
   expand Hermitage Test to 4 MiB**. Review the old and new limits and approve
   with the current administrator passkey. Repeat from a fresh backup if the
   protected state changes before approval.
6. Check `capacityBytes` equals 4,194,304 and the vault is ready. The ordinary
   write ceiling is 3,145,728 bytes. Check all four installations over fresh
   retry and health cycles, allowing at least five minutes for delayed delivery.
   All twelve directions should show reachable and verified with zero conflicts.
   Check the four synchronization alerts and take a new protected backup.

## Failure handling

Before approval, an unchanged vault can keep its old release and limit. If
needed, restore the verified original php.ini from the helper's private copy
after confirming there are no intervening edits. Restart only Test in an
approved window. Check its previous effective capacity and readiness.

After an interrupted approval, check the operation outcome and reopen Test
before considering any retry. The authenticated commit marker publishes the
local limit together with the approved state and audit record. Earlier markers
retain the original limit. Once committed, keep the higher PHP budget and a
migration-aware build. An older reader may reject a larger snapshot or lose
the expansion. Do not downgrade, shrink the budget, restore old shared data
or edit identity or journal files. Investigate any remaining mismatch using
the read-only mesh and transport reports before taking further action.
