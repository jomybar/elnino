# Option C autokit ELF — design sketch

**Goal.** Replace the JS-side iframe/nav chain in [src/main.js:140-205](src/main.js) with a
single ELF that elfldr launches, which itself orchestrates the whole JB2 stack:

```
WebKit → ElNino (Option C) → elfldr :9021 → autokit.elf → {
    kstuff-14.23-fixed  (apply system patches, fork resident)
    pldmgr              (home-screen tile + launch API :8084)
    ftpsrv              (:2121)
    ps5upload           (:9120)
    shadowmountplus     (:10101)
    garlic-savemgr      (:8082)
}
```

End state: one tap of the PS5 home-screen WebKit bookmark gives the full JB2 stack with no Pi
powered or reachable. Matches the known-good Pi JB2 recipe byte-for-byte on what each payload
does; only the orchestrator is different.

Status: **design, not code.** This document gates writing any C. None of the decisions below
are final — they're the shape of the ELF for review.

---

## 1. Why an ELF, not JS

Three problems with the JS-side chain, in priority order:

1. **WebKit navigation kills the context.** `window.location.href` replaces the page, so the
   current main.js can only schedule ONE top-level navigation. Iframe + nav gets us to 2
   payloads (kstuff + pldmgr); 6 payloads need either (a) 5 more iframes layered via timers,
   (b) a server-side orchestrator (this is what the Pi dispatcher does today), or (c) an
   in-console orchestrator — an ELF.
2. **Timing is fragile from JS.** The current main.js uses `setTimeout(…, 8000)` to wait for
   kstuff to settle. That's a guess. kstuff on a slow boot may need 15 s; on a fast boot, 3 s
   is plenty. An ELF can poll for "kstuff bound its control port / published its magic file"
   and advance immediately.
3. **Error recovery.** JS has no way to see whether kstuff actually applied the patches. An
   ELF can read `security_flags` through its own kernel R/W (inherited from the chain or
   re-established) and refuse to launch pldmgr if kstuff failed.

---

## 2. Minimal autokit — v0 (what gets built first)

A tiny C program (~500 LOC) linked against the PS5 SDK (ps5-payload-sdk / ps5-payload-dev).
Statically linked, no sprx dependencies beyond libkernel.

**Build target.** `payloads/autokit.elf`, same shape as the existing `pldmgr_v0.6.6.elf` and
`kstuff-14.23-fixed.elf`: PT_LOAD-style freestanding ELF that elfldr's `sceKernelLoadElf`
spawns. Link with ps5-payload-sdk (clang-18, `-target x86_64-pc-freebsd12-elf`, `--sysroot
$PS5SDK/target`). Entry: `_main(int argc, char **argv, kernel_context_t *kctx)` — same
convention as pldmgr, so it inherits the kernel R/W context ElNino handed off.

**Flow.**

```c
int _main(int argc, char **argv, kctx_t *kctx) {
    log_init("/dev/console");                  // or notify via sceSysUtil
    notify("Option C autokit starting…");

    // Stage 1: apply system patches via kstuff logic (inlined or via loadelf)
    if (!apply_kstuff_patches(kctx)) {
        notify("FATAL: kstuff patches failed");
        return 1;
    }
    notify("System patched (FSELF / target / QA / utoken)");

    // Stage 2: unpack bundled payloads to /data/autokit/
    unpack_bundled_payloads();                 // see §4

    // Stage 3: sequential sceKernelLoadExec of each payload
    const char *chain[] = {
        "/data/autokit/pldmgr.elf",
        "/data/autokit/ftpsrv.elf",
        "/data/autokit/ps5upload.elf",
        "/data/autokit/shadowmountplus.elf",
        "/data/autokit/garlic.elf",
        NULL,
    };
    for (int i = 0; chain[i]; i++) {
        if (!launch_and_wait_bound(chain[i], expected_port[i], 10000)) {
            notify("WARN: %s did not bind port %d", chain[i], expected_port[i]);
            // continue anyway — some payloads bind no port
        }
    }

    notify("Option C autokit: all 5 payloads launched");
    return 0;
}
```

Two orchestration options for Stage 3:

- **v0a — fork/exec each payload.** Simpler. Each payload is its own PID. ElNino + kstuff
  have already patched system-wide `security_flags`, so FSELF loading works for all of them.
  The autokit ELF exits once all are launched; its PID is reaped. pldmgr is responsible for
  the home-screen tile. Downside: no central supervisor if a payload crashes.
- **v0b — autokit stays resident as supervisor.** autokit keeps running, respawns payloads
  that die, exposes a tiny JSON API on :8085 reporting which payloads are up. Downside: more
  code (~1500 LOC), more surface for bugs on 14.23. Decide after v0a works.

Recommend v0a for first cut.

---

## 3. kstuff — bundle or re-implement?

Three options, ranked by risk/effort:

### 3.a  Bundle `kstuff-14.23-fixed.elf` + fork+exec it (v0 preferred)

autokit forks, child does `sceKernelLoadElf` on the bundled kstuff.elf (unpacked to
`/data/autokit/kstuff.elf`), waits for it to signal ready (e.g. kstuff writes a magic file
or binds its control port), then autokit proceeds to the next payload. Zero re-implementation.
~100 LOC of launcher code.

Pro: known-good binary, no cryptographic / offset work needed.
Con: kstuff must be happy being launched by something other than elfldr. In practice it is —
pldmgr can also load it. Needs a quick empirical confirmation.

### 3.b  Link kstuff as a static library

PoxiiTV's kstuff source (if available) compiled into autokit. autokit calls `kstuff_apply()`
directly. No fork/exec. Fastest runtime. Highest engineering effort — requires the kstuff
source, which may not be public for the 14.23-fixed variant.

Pro: single ELF, tightest startup, simplest for the user.
Con: source availability unknown; version drift becomes autokit's problem.

### 3.c  Re-implement kstuff's four writes from the Option C analysis directly

The analysis (§2.B of OPTION_C_CUT_POINT.md) names the exact four writes:

```c
void apply_kstuff_patches(kctx_t *kctx) {
    uint64_t slide        = kctx->kernel_base - 0xffffffff80000000ULL;
    uint64_t secflags_va  = 0xffffffff81c94064ULL + slide;

    uint64_t flags, target;
    kread(kctx, secflags_va + 0x00, &flags,  8);
    kread(kctx, secflags_va + 0x08, &target, 8);

    flags  |= 0x14ULL;
    target  = (target & ~0xff00ULL) | 0x8200ULL;
    uint64_t qa     = 0x0000000000010300ULL;
    uint64_t utoken = 0x0000000100000000ULL;

    kwrite(kctx, secflags_va + 0x00, &flags,  8);
    kwrite(kctx, secflags_va + 0x08, &target, 8);
    kwrite(kctx, secflags_va + 0x24, &qa,     8);
    kwrite(kctx, secflags_va + 0x88, &utoken, 8);
}
```

Plus the cross-process ucred patch loop (walk `allproc`, set `cr_sceAuthID`, etc. for every
process — this is what makes previously-launched apps pick up the new permissions). The Option
C analysis did not fully enumerate kstuff's resident-worker behaviour; that still needs to be
read from PoxiiTV's source or re-derived from runtime traces on the Pi.

Pro: smallest total code (~200 LOC), fully auditable.
Con: duplicates kstuff's offsets table; drifts when Sony releases 14.24 etc. Autokit becomes
the thing we have to recalibrate per firmware.

**Recommendation for v0: option 3.a** (bundle + fork+exec). It's the fastest path to a working
autokit and leaves the hard work for v1.

---

## 4. Payload bundling

Two approaches:

### 4.a  Linker-embedded (one ELF, no filesystem)

Each bundled payload goes in its own `.rodata` section:

```
__attribute__((section(".payloads.kstuff")))
static const uint8_t KSTUFF_ELF[] = {
    #embed "payloads/kstuff-14.23-fixed.elf"    // C23 #embed, clang-18 supports it
};
__attribute__((section(".payloads.pldmgr")))
static const uint8_t PLDMGR_ELF[] = { #embed "payloads/pldmgr_v0.6.6.elf" };
// … etc
```

autokit at runtime writes each to `/data/autokit/`, then `sceKernelLoadElf` each in turn.
One ELF to distribute. Size: ~15 MB total (2 MB kstuff + 3 MB pldmgr + 1 MB ftpsrv + 1 MB
ps5upload + 4 MB shadowmountplus + 2 MB garlic + overhead).

Pro: single file to publish to raw.githubusercontent.com; nothing else to serve.
Con: ElNino's elfldr load path currently caps at 0x80000 bytes (see `p12BuildElfImage` in
[boot.fast.js:5594-5790](src/native/boot.fast.js)) — the chain uploads elfldr.elf in 0x5e000-
byte chunks. A 15 MB ELF won't fit the current uploader. Would need a boot.fast.js change too,
OR autokit hosted as two stages: a tiny 100 KB "stage-1 autokit" that downloads the real
payloads list over HTTP from raw.githubusercontent.com.

### 4.b  Stage-1 autokit + HTTP fetch

autokit itself is small (~100 KB). It fetches each payload URL via libcurl-equivalent
(`sceHttp2*`) from `$PAYLOAD_HOST/*.elf`, writes to `/data/autokit/`, loads. Resumable, each
payload cached after first boot.

Pro: autokit stays small and loadable by the current elfldr chain. Payloads swappable
server-side.
Con: requires network on first run (user's premise is Pi-less, but WiFi is still available).
Second run uses `/data/autokit/*` cache so network outage is OK after first success.

**Recommendation for v0: option 4.b** (stage-1 + HTTP cache). It fits the existing elfldr size
budget without touching boot.fast.js; the user already has WiFi for the first-run fetch; and it
makes payload version bumps a server-side edit, not a rebuild.

---

## 5. UX — how the user triggers the chain

Once autokit works, main.js stops orchestrating. It becomes simply:

```js
const autokitUrl = `${PAYLOAD_HOST}/autokit.elf`;
const dest = 'http://127.0.0.1:9021/?uri=' + encodeURIComponent(autokitUrl);
setTimeout(() => { window.location.href = dest; }, 3000);
```

No iframe, no timing, no fallback. One nav. Autokit handles everything. The user watches
PS5 notifications (via `sceSysUtilSendSystemNotificationWithText`) and knows when the stack
is up.

---

## 6. Open questions — answer before writing C

1. **SDK pick.** ps5-payload-sdk (EchoStretch) vs ps5-payload-dev (older fork) vs a bespoke
   freestanding headers set. Check what kstuff-14.23-fixed was built against — autokit should
   match so symbol compatibility is not another variable. Likely ps5-payload-sdk master.
2. **kctx handoff from elfldr.** Does elfldr on this fork pass `argv[2] = kctx_t *` the same
   way pldmgr expects? Confirm by reading elfldr source or by a 5-line test ELF that logs
   `argv[]`. Needed before writing `apply_kstuff_patches`.
3. **"kstuff ready" signal.** Does kstuff-14.23-fixed write a known magic file (e.g.
   `/data/kstuff.ok`) when it has forked its resident worker? If not, autokit has to poll a
   side-effect of the patches (e.g. `sceKernelOpen("/system_ex/app/…")` succeeding with
   target=0x82) or poll syscall 533/534 behaviour. Read PoxiiTV's kstuff source or the Pi
   dispatcher log sequence to find out.
4. **Resident process lifetime.** If autokit exits after launching the chain, does kstuff's
   resident worker survive? pldmgr's? ElNino's WebKit JS context? All three need to stay
   until the user cold-boots, so no autokit code can `kill()` them. Confirm by letting the
   current Pi chain run end-to-end and `ps` from pldmgr.
5. **Where do the 5 bundled payloads live before publish?** Option C fork's `payloads/`
   already has kstuff + pldmgr. Need ftpsrv + ps5upload + shadowmountplus + garlic too,
   versions matching the Pi `/srv/jb1/payloads/`. Pull them off the Pi with the same `scp`
   command used for kstuff.

---

## 7. Milestones

| M | Deliverable                                                      | Approx effort |
|---|------------------------------------------------------------------|---------------|
| 1 | Analysis (this doc + OPTION_C_CUT_POINT.md)                      | done          |
| 2 | main.js iframe chain (kstuff + pldmgr), live-tested              | 1 session     |
| 3 | autokit.elf v0a — static chain, bundle via HTTP fetch            | 2–3 sessions  |
| 4 | Live test M3 on PS5 (user-operated)                              | 1 session     |
| 5 | Pull remaining 4 payloads off Pi + wire into autokit             | 1 session     |
| 6 | Home-screen bookmark + favicon + first-run detection             | 1 session     |
| 7 | Hardening: resident supervisor (v0b), crash recovery, log viewer | 3–5 sessions  |

Current state: M1 done, M2 edit landed (needs live test on PS5 — out of scope for this session
per the briefing).

---

## 8. What does NOT get built

- No new kernel exploit code. All kernel work is ElNino's chain + kstuff's existing patches.
  autokit is a userland orchestrator, not an exploit.
- No signing / code-signing-cert workflow. autokit is an unsigned FSELF loaded by elfldr; the
  system patches make Sony's signature check return 0. No new crypto.
- No GTA VI / ViceTuner / VTUN00001 / PPSA38500 interaction, per the hard constraint in the
  briefing.
- No live-console testing in this fork's session — user operates PS5. We stage; they run.
