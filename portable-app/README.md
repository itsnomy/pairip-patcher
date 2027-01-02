# PairIP Patcher — standalone Android APK

`PairIPPatcher-portable.apk` (v1.9.3) is a self-contained arm64 Android app. It bundles a
trimmed Python 3.14 runtime, a trimmed Java 21 JRE (`java.base`, used by
reseam's embedded JVM for bundle patches), the patcher UI/server, reseam + the
IdentityCrisis bundle, libtagfree, pdelta and zipalign. No Termux, system Java,
apktool or toolchain setup is needed on the target device.

## Install and run

1. Copy `PairIPPatcher-portable.apk` to the device and install it (allow
   "install unknown apps" for the file manager if prompted).
2. Open **PairIP Patcher**. On first launch it extracts the runtime (~85 MB including the JRE) to
   the app's private files dir, taking a few seconds. Grant storage permission
   when asked so outputs can be written to shared storage.
3. The app starts its local server and loads the patcher UI in a WebView.
4. Optional: use the **Signing key** card to import an EC P-256 or RSA PKCS#8
   `.pk8` key and matching DER `.der` certificate. The pair is validated and stored in
   `Download/PairIPPatcher/keys/`; **Restore built-in key** switches back.
5. Pick or upload the original `.apks`, choose **Play Integrity checks** (**Auto** default,
   **Force on**, or **Off**), and wait for reseam to produce `base.apk`. Step 3 shows the
   read-only integrity scan summary and evidence sites from the baseline.
6. Download `base.apk`, edit it with MT Manager (or another tool), then upload or
   select the edited `base.apk` and finalize (you can change **Play Integrity checks**
   in Step 3 right up to finalize).
7. Use **Download single APK** / **Download patched APKS**. Files are saved to:
   - `/sdcard/Download/PairIPPatcher/out/` normally
   - fallback: `Android/data/com.pairipk.portable/files/PairIPPatcher/out/`
     when shared storage is not writable (e.g. Android 13+ without legacy
     storage). The app shows the exact path in a toast and in the result table.

Working files live in `/sdcard/Download/PairIPPatcher/work/<job>/` and scan roots
include `Download`, so MT Manager's edited copies are picked up by the candidate
lists. Old internal job temp dirs are cleared on each app launch.

## Notes

- v1.9.3 adds Play Integrity / SafetyNet local-check scanning and optional in-place DEX patching (`integrity_scan.py`) via the **Play Integrity checks** selector (**Auto** / **Force on** / **Off**, API `pi=auto|force|off`). Patching runs at finalize on a work copy of the attached edited base using fixed-width primitives (`goto_bypass`, `force_true`, `nop_block`) with no new DEX IDs, unchanged `code_off`/`insns_size`/try tables, and refreshed SHA-1/Adler32. `token()` and `BACKEND_BOUND` token flows are never modified; SDK-only references are left alone (`sdk_only`). IdentityCrisis GDIFF deltas are still recomputed from the patched base to the pristine original and verified `equal=true`, and base/splits/single APK share one signer. Payload version 12.
  - **Auto** patches confirmed local verdict/failure sites (`LOCAL_PARSE`, `LOCAL_GATE`); **Force on** also patches branch-patchable `AMBIGUOUS` / `force_only` sites with a proven non-blocking edge; **Off** skips integrity patching entirely.
  - Play Integrity tokens are Google-encrypted JWEs: backend verification cannot be forged locally. App-specific signer allowlists (e.g. Rollies' local SHA-256 cert-hash check via `getSigningCertificateHistory()` on SDK 36) and the open Rollies merged single-APK launch crash are separate from this feature.
  - Test **both** outputs after patching (patched `.apks` and merged single `.apk`). Real-world results vary by app — sometimes one works while the other does not — so keep the build that runs correctly on your device.
- v1.9.2 fixes PairIP patching for APKs with multiple `com.android.vending` installer-check methods: when reseam aborts with `Pairip: multiple installer checks returning`, the job retries with `removePairip.spoofInstaller=false` so PairIP license checks are still removed without touching unrelated SDK checks. Payload version 11.
- v1.9.1 adds the AGPL-3.0/NOTICE legal card, local legal-text routes, source headers, and packaged third-party/runtime notices; patch behavior is unchanged from v1.9.
- v1.9 adds the **Signing key** import card and `/api/signing-key*` endpoints, with pure-Python EC P-256 and RSA signing support. Imported keys persist outside the extracted payload in `Download/PairIPPatcher/keys/`.
- arm64-v8a devices only (the bundled Python/reseam binaries are arm64).
- Outputs are signed with the reseam key by default (cert SHA-256
  `2f08fb07aa9600cfacc474e6f6a3ca86b611f11bcd476cb1c241ab8607e570f7`),
  v2+v3, alignment preserved. A validated custom EC P-256 or RSA `.pk8` + `.der`
  imported from the UI overrides that key for all base/split/merged outputs in the job.
- The wrapper APK targets SDK 28 so it can execute the bundled binaries from
  its private data directory and use legacy shared storage.
- UI: if startup fails, the error, `server.log`, and device/runtime diagnostics
  (Android version, ABI, file listing, logcat tail) are shown in-app.
- v1.4: new launcher icon — adaptive (`mipmap-anydpi-v26`) for API 26+ with a dark `#0F172A` background and cyan shield "P" artwork, plus legacy PNG fallbacks for every density. Art is generated by `gen_icon.py` during the build into `res/`.
- v1.3: reseam's embedded patch runtime jar is extracted at build time and
  pre-staged, hash-verified, at
  `$TMPDIR/reseam/1.8.2/<sha256>/runtime.jar` before reseam starts, bypassing
  tempfile rename/hardlink failures on devices where that path returned ENOENT.
  The runtime directory is canonicalized to one path spelling, `TAGFREE_LOG`
  lives in the app tmp dir, and reseam failures dump environment + cache
  diagnostics into the job log.
- All bundled ELFs have `$ORIGIN`-relative `DT_RUNPATH` entries, so the loader
  resolves every bundled library without `LD_LIBRARY_PATH` or any host path.
- Every bundled ELF is 16 KB-page aligned (`PT_LOAD` align 0x4000), including
  `libandroid-spawn.so`, which is rebuilt from the vendored Termux source in
  `libandroid-spawn/` instead of copied prebuilt (the packaged one was 4 KB
  aligned and fails on 16 KB page-size devices).
- `server.log` is captured through a pipe reader thread (works from API 24,
  unlike `ProcessBuilder.redirectOutput(File)` which needs API 26).

## Rebuild

```
python3 portable-app/build_apk.py
```

Requires the local Termux tree (`PREFIX`, javac/java 21, d8.jar, aapt2, zipalign,
framework-res.apk) and the reseam binary at the default path. The script stages
the payload, compiles stubs + `MainActivity`, dexes with d8, links with aapt2,
zipaligns and signs with `apksign.py`.

Source layout:
- `src/com/pairipk/portable/MainActivity.java` — launcher, payload extraction,
  runtime spawn, WebView + file chooser + download handler.
- `stubs/android/...` — compile-time Android API stubs (not packaged).
- `AndroidManifest.xml` — component + permissions.
- `build_apk.py` — reproducible builder. Patches ELF RUNPATHs to `$ORIGIN`
  paths and compiles `libandroid-spawn.so` with 16 KB alignment.
- `gen_icon.py` — stdlib PNG icon generator; writes `res/mipmap-*` and the
  adaptive-icon XML, invoked automatically by `build_apk.py`.
- `res/` — generated launcher icon resources (committed for reference).
- `libandroid-spawn/` — vendored Termux `posix_spawn` implementation
  (BSD-2-Clause, from termux-packages).
