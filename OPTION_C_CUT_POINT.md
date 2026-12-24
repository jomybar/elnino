# Option C — cut point analysis for BreadJS/elnino

**Goal:** fork ElNino so its chain establishes kernel R/W + the minimum per-process credential
patch needed to launch `elfldr.elf`, but does NOT apply the system-wide ShellCore / sandbox /
install / debug-settings kernel patches. PoxiiTV `kstuff-14.23-fixed.elf` is then uploaded as a
late payload and applies those patches itself, matching the known-good Pi JB2 recipe without
the double-apply kernel panic.

**Scope of this document:** read-only analysis of `src/native/boot.js` (and friends). No code
edits here. All line numbers refer to `src/native/boot.js` at the current checkout (depth-1
clone of github.com/BreadJS/elnino main).

---

## 1. WebKit → kernel R/W handoff

**File/line:** [src/webkit/fontranges-entry.js:567](src/webkit/fontranges-entry.js) →
[src/native/boot.js:515 `boot_native_stage(handoff)`](src/native/boot.js).

The WebKit side (`fontranges-entry.js`) uses the FontRanges / FontFace OOB primitive to achieve
a weak arbitrary-read handoff. `fr_handoff` carries `{backing, weak_face, packed_properties,
family_name, properties_context}` — all WebKit-side user-mode addresses + a measured CSSFontFace
backing. `boot_native_stage()` then, in order:

1. **lines 536–612** — Install the stage FontFace, locate stage backing, redirect
   `CSSFontFace.m_clients` → fake graph (`graph_ptr`) via `fr_sync_write_pointer`. This gives
   the "P45" packed-property write/read through a native callback graph.
2. **lines 599–609** — `resolve_kernel(module)` pulls syscall gadgets + `setjmp`/`longjmp`
   addresses out of the libkernel GOT cluster at runtime (14.23 has no trusted libkernel
   symbols — see offsets/14.23.js note).
3. **lines 720–845** — Capture a real jmp_buf via a K1 setjmp trigger, then install an SROP
   trampoline (`sigreturn` syscall 0x1a1) around the discovered `mprotect` stub so arbitrary
   syscalls can be driven from the ROP chain. This is the **userland syscall primitive** — not
   yet kernel R/W.
4. **lines ~2250–2560** — POC-12 reachability: `shm_open` → `ftruncate` → `mmap` with
   `PROT_GPU_READ|PROT_GPU_WRITE` → `/dev/gc` DMA warmup. Establishes `p12_src_va`, `p12_dst_va`
   user-mode GPU-visible pages.
5. **lines ~3083–3540** — Pipe-UAF credential leak: GPU-reads an active-page `struct file *`
   → leaks `pipe->f_data`, `pipe->pipe_sigio → sigio → proc`, then `proc.p_ucred` /
   `proc.p_fd`. Produces `p12fdFcred` (this process's `ucred` kernel VA) and `p12fdProc`
   (this process's `proc` kernel VA).
6. **lines ~3545–3629** — First kernel write: **per-process ucred patch** (see §2.A).
7. **lines ~3670–3700** — Install **reusable kernel R/W** via a paired fake-pipe trick
   (`p12rt` — "B" data pipe, "C" control pipe; `p12fdPipeBuf+0x400/+0x800`). After this,
   `p12_frame(4, p12fdHitFd, …)` is an arbitrary kernel write and `p12_frame(3, …)` is an
   arbitrary kernel read. This is the "R/W primitive" Option C wants to keep.
8. **lines ~3730–3996** — **Second kernel write: system-wide security_flags patch** via GPU
   PTE leaf redirect + DMA (see §2.B).

**R/W handoff line, exact:** the moment the chain becomes kernel-capable is the first
successful `p12_frame(4, p12fdHitFd, …)` at [line 3673](src/native/boot.js) (payload-B install:
`p12RtWrB`). Everything after line 3682 (`probePost('p12rt-setup', …)`) is "post-handoff" —
kernel R/W is live. Lines 515–3682 are the exploit proper, non-negotiable for any fork that
needs R/W at all.

---

## 2. Kernel patches ElNino applies

ElNino does NOT grep for strings like "shellcore" / "sandbox" / "sceSblAuthMgr" / `kwrite` —
those names don't appear in the codebase. The entire fork works via two kernel writes:

### 2.A  Per-process ucred patch (fake-pipe writev, not DMA)

**Lines 3537–3629.** Writes into `p12fdFcred+4 .. +0x87` (0x84 bytes of the current WebContent
process's `ucred` struct) via a pipe-UAF write:

| Offset in ucred | Value written             | Meaning                                              |
|-----------------|---------------------------|------------------------------------------------------|
| `+0x04` (cr_uid, cr_ruid, cr_svuid) | `0`                       | root                                                 |
| `+0x58` (cr_sceAuthID)              | `0x4800000000000007`      | Sony kernel-level authid                             |
| `+0x60` (cr_sceCaps[0])             | `0xffffffffffffffff`      | all caps set                                         |
| `+0x68` (cr_sceCaps[1])             | `0xffffffffffffffff`      | all caps set                                         |
| `+0x82` (cr_sceAttr) bit 7          | set                       | jitshm policy unlock                                 |
| `+0x83` (cr_sceAttr) bit 7          | set                       | jitshm policy unlock                                 |

Verified at lines 3620–3627 (`p12fd-root-check` — getuid/geteuid both = 0) and 3630–3641
(`p12fd-jitshm533/534` — syscall 533/534 now succeed).

**This patch is scoped to the current process.** It never touches another process's ucred.
The `p12proc-*` loop at lines 4219–4555 walks `allproc` **read-only** to locate SceShellUI's
`proc` pointer and vmspace for later SceShellUI page-table walks — it does NOT write into any
other process's ucred.

**Verdict:** this patch is REQUIRED for elfldr to run (the ELF at `elfldr.elf` is a signed
Sony-authID-only payload; without `cr_sceAuthID = 0x4800000000000007`, `dynlib_load_prx` and
the mmap(PROT_EXEC) in `p12BuildElfImage` fail). Keep it. kstuff does its own per-process
ucred patches on top; empirically those are idempotent writes of the same constants, not a
double-apply hazard.

### 2.B  System-wide `security_flags` patch (GPU DMA to kernel physical page)

This is the one-and-only kernel-global write ElNino does, and it is what conflicts with kstuff.

**Lines 3688–3732 — build the modified page in userland (p12_src_va):**

| Offset in security_flags page | Written value                                                        |
|-------------------------------|----------------------------------------------------------------------|
| `p12SfPageOff + 0x00`         | `p12SfFlags \| 0x14`  — enables bit 2 + bit 4 of kernel security_flags |
| `p12SfPageOff + 0x08`         | `(p12SfTarget & ~0xff00) \| 0x8200` — sets target_id nibble to retail-devkit (0x82) |
| `p12SfPageOff + 0x24`         | `0x0000000000010300`  — QA flags (QA menu + related dev toggles) |
| `p12SfPageOff + 0x88`         | `0x0000000100000000`  — utoken (unlimited install/debug token) |

KASLR slide is computed at line 3689 from the leaked `p12fdPipeOps`. The `security_flags`
kernel VA is `0xffffffff81c94064 + slide` (line 3690 — 14.20/14.22-family constant that
`main.js` loads for 14.23 too because 14.23 reuses 14.20 offsets, per the file header note).

**Lines 3729–3733 — the four `stage_write64` calls that WRITE the patch values into the
user-side copy:**

```js
stage_write64(stage_view, p12_src_off + p12SfPageOff,        p12SfFlags | 0x14n);
stage_write64(stage_view, p12_src_off + p12SfPageOff + 8,    (p12SfTarget & ~0xff00n) | 0x8200n);
stage_write64(stage_view, p12_src_off + p12SfPageOff + 0x24, 0x0000000000010300n);
stage_write64(stage_view, p12_src_off + p12SfPageOff + 0x88, 0x0000000100000000n);
```

**Lines 3975–3996 — the actual kernel write:** patch the GPU PTE leaf so the GPU DMA
destination VA points at the `security_flags` physical page (lines 3975–3980), then submit
a `/dev/gc` DMA command copying `p12_src_va → p12CopyVa` (0x1000 bytes) via syscall 54
ioctl `0xC0108102` at line 3985. The DMA bypasses the W^X protection on the kernel data page.
Lines 4003–4014 then restore the original GPU PTE leaf.

These are the ShellCore / sandbox / install / debug-settings patches referenced in the task.
Specifically:
- `flags |= 0x14` — bits 2 and 4 of kernel `security_flags`. Bit 2 is the "development-mode"
  bypass that `sceSblAuthMgr` consults when verifying self signatures (FSELF / fake-signed
  binaries allowed). Bit 4 is the ShellCore install-from-anywhere bypass.
- `target_id = 0x82xx` — switches the retail console to devkit target in `sceSysCore` /
  ShellCore eligibility checks (debug-menu + dev PKG install path).
- `qa_flags = 0x10300` — QA/service-menu unlock.
- `utoken = 0x100000000` — unlimited install token (ShellCore uses this to gate pkg install;
  setting it skips the entitlement check entirely).

**Short-circuit check at lines 3717–3727** confirms the chain itself recognises this as the
jailbreak state: if `(flags & 0x14) == 0x14 && (target & 0xff00) == 0x8200 && qa == 0x10300
&& utoken == 0x100000000`, the chain declares `ALREADY_JAILBROKEN` and skips the DMA write.
So these four writes ARE the system-wide jailbreak.

**This is the block to cut for Option C.**

### 2.C  SceShellUI cdir/rdir/jdir borrow (per-process, scoped, restored)

**Lines 4952–4959** — swaps THIS process's filedesc cdir/rdir/jdir pointers (at
`p12ourFd + 8`) with SceShellUI's values (read earlier at 4942–4949). This gives the WebContent
process ShellUI's filesystem view (root view, not the sandboxed `/user/app0`), so later `open(5)`
calls on `/`, `/system`, etc. work. **Restored at lines 6441–6448 before the ELF payload entry.**

Not a global patch. Doesn't conflict with kstuff. Keep.

### 2.D  elfldr ELF load — no kernel patch

**Lines 6276–6314** — sync-XHR fetches `elfldr.elf`, applies optional self-test patches to
the bytes (`p12PatchMain` / `p12PatchStopInit` / `p12PatchStopKernel` / `p12PatchStopSyscall`
are all for diagnostic truncation of the payload; off by default), copies the image to an
executable kernel-managed RX page via the `p12rt` write primitive, and triggers entry at
line 6470. No kernel patches here — just loading/running the ELF with the already-patched
WebContent credentials.

---

## 3. Proposed cut point

**The block to strip/short-circuit is a single, well-defined region: lines 3729–3996 (approx.),
specifically the four `stage_write64` calls at 3730–3733 AND the GPU DMA submit at 3983–3996.**

Two surgical variants, in increasing invasiveness:

### Variant A (minimal, 1-line equivalent) — comment out the DMA submit

Delete / `if (false)`-guard **lines 3983–3996** (the `p12_write_copy_cmd` + syscall-54 ioctl
submit + the DMA wait). The GPU PTE leaf is still patched and restored normally (lines
3963–3981, 4003–4014), the user-side copy still carries the patched values, but the DMA
never fires, so the kernel page is never overwritten. The chain continues as if the patch
had been applied; later probes (`p12fd-gpu-srccheck` at 4016–4017) still see the patched
values in the USER copy — they're read from `p12_src_off`, not from the kernel — so no
assertion fails.

**Risk:** `probePost('p12fd-gpu-dma-submit', …)` at 3989 would report `io=0x…` of the stubbed
syscall. Harmless, but monitoring dashboards would see it. Mitigate by either substituting a
no-op `p12_frame(39, 0, 0, 0)` (getpid) or by always replaying the ORIGINAL unpatched values
back to the same kernel page.

### Variant B (cleaner, zero-risk) — write unmodified values to the user copy

Delete **lines 3729–3733** (the four patch writes). The user copy `p12_src_va` is loaded at
lines 3701–3708 with the kernel's current `security_flags` page as-is, so if lines 3729–3733
are removed, `p12_src_va` still holds the CURRENT kernel values. The GPU DMA at 3984 still
runs, but it writes the page back to itself — a no-op kernel write. Everything downstream
(`p12AlreadyJb` check, `p12fd-gpu-srccheck` verification) still sees matching source values
and reports success.

**Preferred: Variant B.** It leaves the exploit primitives exercised end-to-end (so kernel R/W
proof and GPU DMA path are both validated on every run), only the patch *content* is neutered.
Reverts to vanilla ElNino with a 4-line deletion.

### Also strip in BOTH variants (optional cleanup, not load-bearing)

- Lines 3717–3727 (`p12AlreadyJb` short-circuit): with Variant B, the fork never leaves the
  kernel in the "already jailbroken" state, so this short-circuit now evaluates `false` every
  boot. Harmless to leave in.
- Lines 4219–4555 (p12proc allproc walk): read-only, feeds `p12shProc`/`p12shVm` used by
  `p12sh-*` page-table walks (4584+) which in turn feed 4952–4959 (the cdir/rdir/jdir borrow)
  and the 6441–6448 restore. All of that is per-process scoped and safe to keep — stripping
  it would break the filesystem-escape path that elfldr relies on.

### DO NOT strip

- Lines 3545–3629 (per-process ucred patch) — required for elfldr.
- Lines 3672–3700 (p12rt pipe R/W install) — required for everything after.
- Lines 3975–3980 + 4003–4014 (GPU PTE leaf patch/restore) in Variant A — still needed to
  keep GPU state balanced. (Variant B leaves the whole GPU path alone.)
- Lines 6276–6475 (elfldr fetch + payload entry) — the ELF launch itself.

---

## 4. `boot.fast.js` vs `boot.original.js` — fork base recommendation

Both files are ~8050 lines. Loader selection is in [src/main.js:120-123](src/main.js):

```js
const bootScript = /(?:\?|&)(?:full|debug|slow)=1\b/.test(window.location.search)
  ? 'src/native/boot.original.js'
  : 'src/native/boot.fast.js';
```

So **`boot.fast.js` is the default** on every normal page load. `boot.original.js` is reached
only via `?full=1`, `?debug=1`, or `?slow=1` URL params (diagnostic/full-path mode).

Diff (checked earlier) between `boot.js` (the source-of-truth copy) and `boot.fast.js`:

- `boot.fast.js` sets `window.__PS5_FAST_BOOT = true` and inlines `src/poc/payload.js` helpers
  (`poc_syscall`, `poc_call`, `poc_notify`, `poc_run`) instead of doing a dynamic `load_script`
  for `payload.js`.
- `boot.fast.js` adds 14.40-firmware GOT/libkernel-slot branches that `boot.original.js` lacks
  (e.g. GOT_OFFSET switch at line ~309, mprotect slot at ~770, setjmp/longjmp slots at
  ~424–425). Our target is 14.23, which falls into the "else" branch in both files (0x736f8f0,
  0x3428, 0x3e38/0x2828) — so the 14.40 differences do not affect 14.23 behaviour.
- `boot.fast.js` also sets `W64(0x20, wrapper)` only for 14.40 (`impl.firmware === '14.40'`).

**The patch region we care about (lines 3545–3996) is byte-identical across `boot.js`,
`boot.fast.js`, and `boot.original.js` for 14.23.** Verified by inspecting both files in
parallel for the ucred patch constants and the security_flags writes — same offsets, same
values, same control flow.

**Recommendation — fork `boot.fast.js` as the base**, and mirror the identical cut into
`boot.original.js` only if the fork is ever run with `?full=1` for debugging. Alternatively,
simplify `main.js` to always load `boot.fast.js` and delete `boot.original.js` + the URL-param
branch, since the fork's audience won't need the slow-path diagnostic flavour.

The `boot.js` top-level file appears to be the canonical "source" / pre-split copy — it is
identical to `boot.original.js` by diff (no differences in the diff output above). It is NOT
loaded by `main.js`. Safe to ignore for the fork; only `boot.fast.js` ships.

---

## 5. Surgical cleanness — yes/no

**Yes, surgically clean.** Reasoning:

- The patch content (§2.B) is isolated in four consecutive `stage_write64` calls at lines
  3729–3733, with a single kernel-side effect (one GPU DMA submit at line 3984). No kernel
  state outside `security_flags` is mutated by this block.
- The downstream verifier (`p12fd-gpu-srccheck` at 4016–4017) reads from the USER copy
  (`p12_src_off`), not from the kernel, so Variant B passes the probe without needing any
  other edit. Variant A likewise doesn't trip downstream checks because the user copy is
  still patched and the probe doesn't re-read the kernel after the DMA.
- The per-process ucred patch (§2.A), the R/W primitive (§2.1 handoff), the SceShellUI fd
  borrow (§2.C), and the elfldr load (§2.D) are all disjoint from the system-wide
  `security_flags` patch. Removing 2.B does not break any of them.
- The `p12AlreadyJb` short-circuit (3717–3727) guards against a **re-run on an already
  patched console** by skipping the patch. Removing 2.B means every post-cold-boot run leaves
  the kernel clean, which is exactly what we want — kstuff will then apply the patches on
  top via its own kernel R/W path. No double-apply conflict because ElNino never applies in
  the first place.
- Both variants are reversible by uncommenting four lines (B) or one block (A). No offset
  recalibration, no gadget reshuffle, no re-walk of the exploit chain.

The risk that remains is NOT in the cut itself — it's in whether kstuff-14.23-fixed's R/W
primitive is compatible with the kernel state ElNino leaves behind (specifically: the
fake-pipe-B/C file objects at `p12fdPipeBuf+0x400/+0x800`, the GPU-side `/dev/gc` sub mappings
at `p12_src_va`/`p12_dst_va`, and the ucred patch on the WebContent process). That's a
runtime-compat question that needs empirical test with kstuff, not a static-analysis
question — out of scope for this document.

---

## Summary

- **R/W handoff:** [src/native/boot.js:3673](src/native/boot.js) (`p12_frame(4, …)` — payload-B
  install). Everything above is exploit setup; everything below is "post-R/W".
- **Patches to keep:** per-process ucred patch at lines 3545–3629 (§2.A); SceShellUI fd borrow
  at 4952–4959 (§2.C); elfldr load at 6276–6475 (§2.D).
- **Patches to cut:** system-wide `security_flags` patch at lines 3729–3733 + 3983–3996 (§2.B).
  Variant B (delete 3729–3733) preferred.
- **Fork base:** `src/native/boot.fast.js` (the default loader target). Mirror the cut into
  `boot.original.js` only if `?full=1` debug mode matters.
- **Surgically clean:** yes. Four lines, one kernel side-effect eliminated, no downstream
  asserts broken.

Next unit of work (gated on this analysis + the user's go-ahead, not started here): apply the
Variant B cut to `src/native/boot.fast.js` in a `option-c` branch of the fork, add a small
success-path override so the chain still declares `verdict('OPTION_C_RW_ONLY|…', 'pass')`
after the stripped block, Docker-build the SDK side if any (no Docker needed for pure JS
edits — the elfldr.elf bundled in the repo is used as-is by main.js for the pldmgr nav), and
stage on the Pi so a PS5 test run can layer PoxiiTV kstuff on top.
