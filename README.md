# PairIP Patcher — Reseam workflow and standalone Android app

On-device pipeline for patching PairIP / IdentityCrisis-protected Android apps while keeping the PairIP VM working (no Play Store redirect, crash, or white screen). The original APK is preserved as the IdentityCrisis reconstruction target; the patched base can be edited in MT Manager, then finalized, re-signed, verified, and packaged as either a split `.apks` or a merged standalone `.apk`.

Two frontends share the same pipeline:

- **Standalone Android app** — `portable-app/PairIPPatcher-portable.apk` (v1.9.3). Self-contained: bundles Python, a trimmed Java runtime, reseam, the patch bundle, signing/delta helpers, and a local WebView UI. No Termux or external toolchain on the target device.
- **Termux / Linux CLI** — `finalize-pairip-apks.py`, `pairipk_ui.py`, and `apks2apk.py`. Use your own installed Python, Java, `zipalign`, and `apksigner`.

## Features

- Runs reseam 1.8.2 with the fixed `identity-crisis` 1.9.0 bundle. Apps whose Pairip VM key is Play-managed are detected via `isEncryptionKeyPresent`: `pairipVmIntegrity` refuses to keep such a VM, so the pipeline switches to `removePairip` with `killVM=true` + `identityCrisis` + `spoofApkFileAccess`. For those jobs it also rewrites the manifest `appComponentFactory` from `com.pairip.vmencryption.KeyImportAppComponentFactory` to `androidx.core.app.CoreComponentFactory` (so the app no longer bounces to the Play Store for the missing VM key) and patches the remaining virtualized reflection stubs in place (`dex_patch.py`: super/hook-helper delegation, `App.onCreate` field-init call, null-binder returns, `return-void`; no new dex IDs, checksum/signature refreshed).
- Prepares the reseam input first: strips pairip components nested inside other pairip components from the base manifest (their deletion order otherwise dead-handles the child element) and re-signs the edited base, since `spoofApkFileAccess` requires the input to still match its signature.
- Local web UI (`ThreadingHTTPServer`, stdlib only) for selecting/uploading an original `.apks` or `.apk`, waiting for the reseam baseline, downloading `base.apk`, attaching the MT-edited base, and downloading the result.
- Play Integrity / SafetyNet local-check scan and in-place DEX patching (`integrity_scan.py`) with a **Play Integrity checks** selector (**Auto** default, **Force on**, **Off**) in Step 1 and Step 3. Pure-Python fixed-width rewrites only; `token()` and backend-bound token flows are never modified, and IdentityCrisis deltas are recomputed from the patched base against the pristine original.
- The UI can import a custom signer directly: choose an unencrypted EC P-256 or RSA PKCS#8 `.pk8` key plus matching X.509 DER `.der` certificate. The pair is validated before activation, stored outside the extracted payload in `Download/PairIPPatcher/keys/`, and used for the base, splits, and merged APK; the built-in key can be restored with one click.
- Regenerates the `assets/IdentityCrisis` GDIFF delta from the edited base against the untouched pristine original.
- Preserves baseline ZIP layout, entry order, compression, and non-signature `META-INF` metadata; rejects deleted baseline entries.
- Allocates new dex payloads into the next contiguous `classesN.dex` slots and validates DEX headers and the 64K method-id limit.
- Pure-Python APK Signature Scheme v2 + v3 signer/verifier (`apksign.py`) for the portable app and the on-device UI.
- Generates GDIFF deltas without Java using the native `pdelta` helper (`gdiff.py`).
- Merges split APKs into a standalone APK (`arsc_merge.py` + `apk_merge.py`): merges `resources.arsc`, copies split resources/libs/assets, strips `requiredSplitTypes` / `splitTypes` from the binary manifest, and rebuilds the base delta against the pristine original base.
- Self-contained portable build with `$ORIGIN`-relative ELF RUNPATHs, 16 KB-aligned ELFs, a trimmed CPython runtime, a jlinked Java 21 `java.base` + `jdk.crypto.ec` JRE, and the `libtagfree.so` shim needed by reseam's embedded JVM.
- Signed with one persistent key across base and splits; outputs verify with `apksigner`, `zipalign -P 16 4`, and byte-exact IdentityCrisis reconstruction.

## Quick start — standalone Android app (recommended)

### Requirements

- `arm64-v8a` device, Android 7.0+ (minSdk 24, targetSdk 28).
- About 85 MB free space for the extracted runtime.
- MT Manager (or another APK editor) if you want to edit the baseline `base.apk` by hand.

### Install and use

1. Install `portable-app/PairIPPatcher-portable.apk` on the device (allow "install unknown apps" if prompted).
2. Open **PairIP Patcher**. On first launch it extracts the runtime (~85 MB) to the app's private files directory (`/data/data/com.pairipk.portable/files/runtime`). Grant storage permission when asked.
3. The app starts its local Python server and opens the patcher UI in a WebView.
4. Optional: open the **Signing key** card, choose your `.pk8` private key and matching `.der` certificate, then tap **Import PK8 + DER**. Leave it untouched to use the built-in reseam key.
5. Select or upload the pristine original `.apks` / `.apk`. Wait for reseam to produce the baseline.
6. Download `base.apk`, edit it in MT Manager, and save the edited copy. Keep all baseline entries; do not edit or delete `assets/IdentityCrisis`, `assets/IdentityCrisis.config.*`, `lib/<abi>/libIdentityCrisis.so`, or the extension dex files.
7. Upload or select the edited `base.apk` in the app and finalize.
8. Download **single APK** or **patched APKS**.

Outputs are written to:

- `/sdcard/Download/PairIPPatcher/out/` normally
- `Android/data/com.pairipk.portable/files/PairIPPatcher/out/` as fallback when shared storage is not writable

Working files live under `/sdcard/Download/PairIPPatcher/work/<job>/`, and scan roots include `Download` so MT Manager's edited copies appear in the candidate lists.

### Current portable build

| Property | Value |
|---|---|
| Package | `com.pairipk.portable` |
| Version | 1.9.3 (versionCode 13, payload version 12) |
| File | `portable-app/PairIPPatcher-portable.apk` (tracked in this repo) |
| Size | 43,308,711 bytes |
| MD5 | `a978419978e26fe08e1b99e2fbdf0d91` |
| SHA-256 | `b241e2f318812a122b7a2d778009fdcada10aa7e0d13398e580497d54d654bff` |
| GitHub release | [`v1.9.3`](https://github.com/itsnomy/pairip-patcher/releases/tag/v1.9.3) |
| Min SDK / target SDK | 24 / 28 |
| ABI | arm64-v8a only |
| Icon | adaptive (`mipmap-anydpi-v26`) + legacy PNG fallbacks for every density, generated by `portable-app/gen_icon.py` |
| Signing | APK Signature Scheme v2 + v3, v1 disabled |
| Signer cert SHA-256 | `2f08fb07aa9600cfacc474e6f6a3ca86b611f11bcd476cb1c241ab8607e570f7` |

Outputs are signed with the persistent reseam key (`reseam-files/patched.pk8` + `patched.der`) unless a custom key is imported in the UI. Android will not update over a store-installed copy signed with a different certificate; uninstall the existing app first (this clears its data), or reuse the same key for in-place updates.

### Import a custom signing key

The **Signing key** card at the top of the web UI accepts two files:

- `*.pk8` — unencrypted EC P-256 or RSA private key in PKCS#8 DER format.
- `*.der` — the matching X.509 certificate in DER format.

The server validates that the private key and certificate match and that the pure-Python signer can parse them before replacing the active key. The imported files are written atomically to:

```text
/sdcard/Download/PairIPPatcher/keys/custom.pk8
/sdcard/Download/PairIPPatcher/keys/custom.der
```

If shared storage is unavailable, the same `keys/` directory is created under the app's fallback `PairIPPatcher` root. This directory is outside the extracted payload, so upgrading the portable APK and re-extracting payload version 12 does not remove the key. **Restore built-in key** deletes the two custom files and immediately returns to `reseam-files/patched.pk8` + `patched.der`.

Generate a compatible EC P-256 pair with OpenSSL:

```sh
openssl ecparam -name prime256v1 -genkey -noout -out custom.key
openssl pkcs8 -topk8 -nocrypt -in custom.key -outform DER -out custom.pk8
openssl req -x509 -new -key custom.key -out custom.crt -days 10000 -subj "/CN=PairIPK custom"
openssl x509 -in custom.crt -outform DER -out custom.der
```

For RSA instead:

```sh
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out custom.key
openssl pkcs8 -topk8 -nocrypt -in custom.key -outform DER -out custom.pk8
openssl req -x509 -new -key custom.key -out custom.crt -days 10000 -subj "/CN=PairIPK custom"
openssl x509 -in custom.crt -outform DER -out custom.der
```

For an existing JKS/PKCS#12 key, export/convert it to unencrypted PKCS#8 DER and DER certificate first. The bundled pure-Python signer supports EC P-256 and RSA (PKCS#1 v1.5 + SHA-256) for both v2 and v3; the Termux `apksigner` CLI path also accepts other schemes/key types supported by apksigner.

The import API is also scriptable:

```sh
python3 - <<'PY'
import base64, json, urllib.request
body = json.dumps({
    "key_b64": base64.b64encode(open("custom.pk8", "rb").read()).decode(),
    "cert_b64": base64.b64encode(open("custom.der", "rb").read()).decode(),
}).encode()
req = urllib.request.Request(
    "http://127.0.0.1:8787/api/signing-key/import",
    data=body, headers={"Content-Type": "application/json"}, method="POST")
print(urllib.request.urlopen(req).read().decode())
PY
```

`GET /api/signing-key` reports the active source, certificate SHA-256, and paths; `POST /api/signing-key/reset` removes the imported pair.

### What is bundled in the APK

| Component | Role |
|---|---|
| `runtime/py` | Trimmed CPython 3.14 (no ssl/crypto) |
| `runtime/jre` | Jlinked Java 21 `java.base` + `jdk.crypto.ec`, used by reseam's embedded JVM |
| `runtime/bin/reseam` | reseam 1.8.2 arm64 binary |
| `runtime/app/reseam-files/` | Fixed IdentityCrisis bundle, trust key, signing key/cert |
| `runtime/app/reseam-runtime.jar` | Reseam's embedded patch runtime jar, pre-staged before launch |
| `runtime/app/libtagfree.so` | `LD_PRELOAD` shim keeping `PR_TAGGED_ADDR_ENABLE` set and fixing heap pointer tags |
| `runtime/bin/pdelta` | Native GDIFF delta maker |
| `runtime/bin/zipalign` | Alignment check/tool |
| `runtime/app/*.py` | UI, merge, signing, GDIFF, and APKS conversion scripts |
| `runtime/lib/libandroid-spawn.so` | Rebuilt 16 KB-aligned Termux `posix_spawn` |

On first launch `MainActivity` extracts `assets/payload.zip`, sets `PYTHONHOME`, `LD_LIBRARY_PATH`, `JAVA_HOME`, `JAVA_TOOL_OPTIONS`, `TMPDIR`, `HOME`, `PATH`, and the `PAIRIPK_*` variables, then starts the bundled Python server. All bundled ELFs use `$ORIGIN`-relative RUNPATH entries and 16 KB `PT_LOAD` alignment; no host or Termux paths are required.

More detail: [`portable-app/README.md`](portable-app/README.md).

## Quick start — Termux / Linux CLI

### Prerequisites

- Python 3.9+
- Java and `javac` (OpenJDK 17+; 21 tested)
- `zipalign` and `apksigner` in `PATH`
- `unzip` optional (used in extraction examples)
- For the baseline step: the reseam CLI from <https://github.com/arghya339/reseam/releases> matching your platform

On Termux:

```sh
pkg update
pkg install -y openjdk-21 python curl unzip apksigner
# ensure zipalign is available in PATH
```

Termux release binaries are Android ELF files linked against `/system/bin/linker64`; they run inside Termux, not on desktop Linux. On desktop Linux, use a Linux reseam build from the same releases.

### Download reseam 1.8.2

```sh
mkdir -p ~/bin
cd ~/bin
curl -fL -O "https://github.com/arghya339/reseam/releases/download/v1.8.2/reseam-1.8.2-termux-arm64-v8a"
echo "150f03d9953cac68ba5fb8fdaa85a2d661d5acca95cdcdb1dd202e6c05897d11  reseam-1.8.2-termux-arm64-v8a" | sha256sum -c -
chmod 755 reseam-1.8.2-termux-arm64-v8a
ln -sf reseam-1.8.2-termux-arm64-v8a ~/bin/reseam
~/bin/reseam --version
```

Other v1.8.2 Termux assets:

```
26fb0053ba57a44a469cc82d0d9aa6091a400c09245afdebdd8643941947437e  reseam-1.8.2-termux-armeabi-v7a
bdf2d9403e86a69a82bfb16f09dcf5b38dcb6bbff7f8effef0145e86ca751fda  reseam-1.8.2-termux-x86_64
228d327e22e01740ba347cf098db5c80da0df6226e33195c958f871561df8119  reseam-1.8.2-termux-x86
```

### Files used by the pipeline

| File | Role |
|---|---|
| `reseam-files/identity-crisis-patched.reseam` | Fixed identity-crisis 1.9.0 bundle (skips the missing-Application `attachBaseContext` hook) |
| `reseam-files/bundle-signing.pub` | Trust key for the fixed bundle |
| `reseam-files/patched.pk8` + `patched.der` | Persistent APK signing key and certificate |
| `reseam-files/` + `finalize-pairip-apks.py` | Keep them together; the finalizer resolves the bundle JAR and signing key from this folder automatically |

### 1. Build the PairIP baseline from the pristine original

Do not edit the original input. The baseline must be built from the pristine original, because IdentityCrisis embeds that original APK and spoofs its certificate.

```sh
cd /path/to/project
RESEAM="$HOME/bin/reseam"
BUNDLE="$PWD/reseam-files/identity-crisis-patched.reseam"
TRUST="$(cat "$PWD/reseam-files/bundle-signing.pub")"
KEY="$PWD/reseam-files/patched.pk8"
CERT="$PWD/reseam-files/patched.der"

RESEAM_JVM_HEAP=512m "$RESEAM" patch target.apks \
  --bundle "$BUNDLE" \
  --trust "$TRUST" \
  --preset none \
  --enable top.madkarma.patches.universal.pairip.pairipVmIntegrity \
  --key "$KEY" \
  --cert "$CERT" \
  --output target-baseline.apks
```

Use `.apks` paths for a split app and `.apk` paths for a standalone app. `--preset none --enable ...pairipVmIntegrity` pulls in `removePairip`, `spoofApkFileAccess`, and `identityCrisis`.

### 2. Extract and edit the baseline base APK

```sh
mkdir -p ~/work
unzip -p target-baseline.apks base.apk > ~/work/base.apk
```

Open `~/work/base.apk` in MT Manager, make edits, and save as `~/work/base-edited.apk`.

- Start from the baseline `base.apk`, never the pristine `base.apk`.
- Keep all baseline entries; the finalizer fails if a baseline entry is missing.
- Do not edit or delete `assets/IdentityCrisis`, `assets/IdentityCrisis.config.*`, or `lib/<abi>/libIdentityCrisis.so`.
- Keep all extension dex files. Add new dex files as root `classesN.dex` slots or pass them outside with `--add-dex helper.dex`.
- MT Manager may re-sign the edited APK with a test key; the finalizer strips v1 signature artifacts and re-signs with the persistent reseam key.
- Leave splits untouched unless you intentionally regenerate their deltas too.

Preview changes:

```sh
python3 finalize-pairip-apks.py --diff-only \
  --baseline target-baseline.apks \
  --edited-base ~/work/base-edited.apk
```

### 3. Finalize and verify

```sh
python3 finalize-pairip-apks.py \
  --original target.apks \
  --baseline target-baseline.apks \
  --edited-base ~/work/base-edited.apk \
  -o target-final.apks
```

Verify only:

```sh
python3 finalize-pairip-apks.py --verify-only \
  target-final.apks \
  --original target.apks
```

Install the resulting `.apks` with SAI or MT Manager's APKS installer (select all splits), or install a standalone `.apk` normally. Uninstall differently signed builds first.

### Overlay mode (scripted edits)

Create a directory mirroring APK entry paths:

```sh
mkdir -p ~/work/overlay/assets
cp ~/work/helper.dex ~/work/overlay/classes8.dex
cp ~/work/payload.bin ~/work/overlay/assets/payload.bin

python3 finalize-pairip-apks.py \
  --original target.apks \
  --baseline target-baseline.apks \
  --overlay ~/work/overlay \
  --add-dex ~/work/helper.dex \
  -o target-final.apks
```

Overlay paths matching baseline entries replace them; new paths are added. Root `classesN.dex` files are assigned to the next free slot. Reserved `assets/IdentityCrisis*` and JAR signature files are rejected.

### Convert an already-patched `.apks` to a single `.apk`

```sh
python3 apks2apk.py original.apks patched.apks output.apk
```

The local web UI also produces a single merged APK directly with its **Download single APK** action.

## Local web UI (`pairipk_ui.py`)

Run on Termux/Linux:

```sh
./pairipk-ui.sh
# or
python3 pairipk_ui.py
# choose a port
python3 pairipk_ui.py --port 9000
```

It binds `127.0.0.1` (trying successive ports if the default is busy), opens the browser unless `--no-open` is passed, and serves a single-page UI with upload, candidate scanning, job status, edit/finalize, and download endpoints.

Environment variables:

| Variable | Default | Purpose |
|---|---|---|
| `PAIRIPK_PORT` | `8787` | Starting local HTTP port |
| `PAIRIPK_SHARED_ROOT` | `/sdcard/pairipk-test` | Root for shared work/output dirs |
| `PAIRIPK_WORK` | `<root>/work` | Staged jobs visible to MT Manager |
| `PAIRIPK_OUT` | `<root>/easyurdu` | Output directory for final files |
| `PAIRIPK_NO_OPEN` | `0` | Skip launching a browser |
| `PAIRIPK_PORTABLE` | `0` | Enable bundled-runtime mode (used by the APK wrapper) |
| `PAIRIPK_PREFIX` | Termux prefix | Runtime prefix in portable mode |
| `RESEAM_BIN` | auto-detected | Override reseam binary path |
| `JAVA_HOME` | auto-detected | Java 21 installation used by reseam/tools |

### Play Integrity local checks (`integrity_scan.py`)

Both Step 1 (original selection) and Step 3 (edited base finalize) expose a **Play Integrity checks** dropdown — **Auto** (default), **Force on**, **Off** — kept in sync and remembered in `localStorage`. HTTP clients can pass `pi=auto|force|off` on `POST /api/start` and `POST /api/finalize` (anything else returns HTTP 400; `/api/finalize` without `pi` keeps the job's current mode).

When reseam finishes a baseline, `scan_apk` runs read-only on that baseline (never on `edited_path` or the original upload) and Step 3 shows the summary plus expandable evidence sites. At finalize, `patch_apk` runs on a fresh work copy (`finalize/pi-base.apk`) of the attached edited base. If the pass raises an error, the work copy is restored from the untouched attached base and finalize continues unpatched.

Findings are classified into four buckets:

| Bucket | Meaning | Patched by |
|---|---|---|
| `LOCAL_PARSE` | Verdict claims checked locally (`equals("PLAY_RECOGNIZED")`, `JSONObject.getBoolean`/`optBoolean`, etc.) | Auto, Force on |
| `LOCAL_GATE` | Local blocking action on failure/exception (`finish`, `finishAffinity`, `Dialog.show`, `System.exit`, `Process.killProcess`) in catch handlers, failure callbacks, or `direct_R` methods | Auto, Force on |
| `BACKEND_BOUND` | Integrity token reaches network/`OutputStream.write`/WebView sinks | Never |
| `AMBIGUOUS` | Indirect or unresolved flow, including force-only local verdict branches (`force_only=True`) | Force on (branch sites with a proven non-blocking edge only; info-only sites never patch) |

Apps that only reference Play Integrity through SDK internals (`com.google.android.play.core`, `gms`, `firebase`, AppsFlyer collectors) are reported as `sdk_only` with 0 sites and 0 patches; apps with no references report `none`.

Patching invariants (enforced per method and re-verified by re-decoding before commit):

- **Three fixed-width primitives**, original instruction starts preserved:
  - `goto_bypass`: 2-unit `if-*` → `goto/16` to an edge proven non-blocking by path-outcome analysis seeded from exact register constants at the branch (`_edge_outcomes` / `_resolve_nonblocking_edge`; never guesses when both arms block or both return 0).
  - `force_true`: 1-unit `move-result vR` (`vR <= 15`) between verdict call and `return vR` → `const/4 vR, #1` (covers `return x.equals(...)` and helper boolean returns).
  - `nop_block`: 3-unit void blocking `invoke-*` → three `NOP` units only when the following instruction is not `move-result*` and units `p+1`/`p+2` are not branch targets or exception handler entries.
- No new string, type, method, or field IDs; `code_off` and `insns_size` unchanged; try/catch tables and handler entries unchanged; DEX SHA-1 and Adler32 refreshed.
- `token()` and token bytes are byte-identical in every mode. `BACKEND_BOUND` flows are left alone — Play Integrity tokens are Google-signed JWEs, so local DEX edits cannot forge a backend verdict.
- DEXes with SDK-internal callers or try/handler layouts that fail pre-commit validation revert that method cleanly. Running `patch_apk` a second time on already-patched output is idempotent (`patched=0`, byte-identical DEX).

IdentityCrisis and signing stay intact because `pi-base.apk` feeds `build_unsigned_base` and `build_single_apk`: canonical `libIdentityCrisis.so` and `IdentityCrisis.config.*` come from the reseam baseline, a fresh GDIFF delta is computed from the patched base prefix to the **pristine original** base, `delta_verify` asserts byte-exact reconstruction (`equal=true`), and base, splits, and the merged single APK all use the same signer.

What this does **not** solve: server-side token verification (by design), app-specific signer allowlists (for example Rollies' local SHA-256 cert-hash gate against `getSigningCertificateHistory()` on Android 16 / SDK 36), or the separately tracked Rollies merged single-APK launch crash. Also test **both** outputs after patching — in some cases the merged single APK works while the patched `.apks` does not, or vice versa; keep the one that runs correctly on your device.

## How the pipeline works

1. **Pristine original stays untouched.** It is the byte-for-byte target for IdentityCrisis reconstruction and the source of the original signer certificate.
2. **Input preparation (`prepare_reseam_input`).** The pristine base is extracted as `orig_base` *before* any edit, so the delta target stays byte-exact. The copy reseam will read is then fixed up: pairip components nested inside another pairip component are cut from the base manifest (`axml_edit.strip_nested_pairip`), and that base is re-signed with the pipeline key — `spoofApkFileAccess` verifies the input still matches its signature ("Patch the APKs as distributed"). The patch set is chosen from the dex: `pairipVmIntegrity` when no Play-managed VM key is present, otherwise `removePairip` + `identityCrisis` + `spoofApkFileAccess`.
3. **Reseam baseline.** reseam patches the prepared input, producing a base with IdentityCrisis hooks, extension dex files, `libIdentityCrisis.so`, and an `assets/IdentityCrisis` delta that rebuilds the pristine APK.
4. **Base staging and editing.** The baseline base is extracted and edited (MT Manager or overlay). The edited base keeps the baseline layout and all non-IC entries.
5. **Finalize.**
   - Copies the attached edited base to a work copy and applies the selected Play Integrity local-check mode (`integrity_scan.patch_apk`) to that copy only.
   - Stages the (optionally PI-patched) work copy preserving entry order, compression style, and non-signature `META-INF` metadata.
   - Inserts new dex/assets before the IdentityCrisis suffix; ignores JAR signatures and `assets/IdentityCrisis*`.
   - Aligns with `zipalign -f -P 16 4`.
   - Recomputes the base GDIFF delta from the aligned prefix `[0, IdentityCrisis local-header offset)` to the full pristine original base APK.
   - Raw ZIP surgery replaces the last `assets/IdentityCrisis` entry without moving any earlier byte.
   - Signs with the persistent reseam key using `--alignment-preserved true`.
   - Verifies signatures at the package's real min SDK (a split without its own `uses-sdk` inherits the base's, so it is not mistaken for a min-SDK-1 component that needs a v1/JAR signature), alignment, ZIP CRCs, and byte-exact delta reconstruction of the pristine original.
6. **Single-APK merge (optional).**
   - `arsc_merge.py` merges split `resources.arsc` tables into the base table.
   - `apk_merge.py` copies split `res/*` and `lib/*` entries, strips `android:requiredSplitTypes` / `android:splitTypes` from the binary manifest, drops config IdentityCrisis deltas, and recomputes the base delta against the pristine original base.
   - The merged APK is zipaligned and signed; the runtime builds IdentityCrisis only from the base delta when `splitNames=[]`.
7. **Output.** Either the `.apks` container or a standalone `.apk`, both usable on-device.

### IdentityCrisis delta format

`assets/IdentityCrisis` is a gzip stream whose decompressed payload is:

```
8 bytes big-endian: targetSize
8 bytes big-endian: targetCrc32
N bytes:           GDIFF stream (com.nothome.delta.GDiffPatcher format)
```

For split apps, `assets/IdentityCrisis.<split_name>` deltas are stored in the base APK immediately before the base delta; the base delta must be the last entry. Split delta sources are the final aligned split APK prefixes up to the split's central-directory offset.

### Signing and alignment

- Default key: `reseam-files/patched.pk8` (EC P-256), certificate: `reseam-files/patched.der`.
- UI override: validated `keys/custom.pk8` + `keys/custom.der` under `PAIRIPK_SHARED_ROOT` (normally `/sdcard/Download/PairIPPatcher/keys/`) wins over the bundled default.
- Java keystore export: `reseam-files/patched.jks`, alias `reseam`, store password `pairipk` (JKS, EC key + self-signed cert, SHA-256 `2f08fb07…e570f7`).
- Default certificate SHA-256: `2f08fb07aa9600cfacc474e6f6a3ca86b611f11bcd476cb1c241ab8607e570f7`; imported keys have their own fingerprint shown in the UI and result table.
- v1 signatures are stripped/disabled; all components in one job share the active signer.
- `--alignment-preserved true` is mandatory so signing does not shift the delta-covered prefix.
- Do not re-run `zipalign` after replacing the IdentityCrisis payload.
- The portable app signs v2 + v3 with the pure-Python `apksign.py`; the Termux CLI finalizer signs v2 with `apksigner`.
- Tools that need a Java keystore can use the JKS directly: `apksigner sign --ks reseam-files/patched.jks --ks-pass pass:pairipk --ks-key-alias reseam ...`.

### Why `libtagfree.so` exists

reseam's embedded JVM clears `PR_TAGGED_ADDR_ENABLE` via `prctl(PR_SET_TAGGED_ADDR_CTRL, 0)` on Android, which makes the kernel reject tagged heap pointers in syscall arguments. `libtagfree.so` keeps the tagged-address bit enabled and restores the `0xb4` heap pointer tag in `free`/`realloc`/`malloc_usable_size`. Without it, reseam's bundle loading fails. The portable app preloads it automatically for reseam; on Termux, `main_env()` in `pairipk_ui.py` sets `LD_PRELOAD` to the bundled copy.

### Why `runtime.jar` is pre-staged

reseam's desktop host embeds a patch `runtime.jar` and extracts it to `$TMPDIR/reseam/1.8.2/<sha256(runtime.jar)>/runtime.jar` with `tempfile` + `persist_noclobber` (`renameat2` / hardlink fallback). On some Android devices that path fails with `ENOENT` (`JVM error: IO error: No such file or directory (os error 2)`). The portable build extracts the exact jar from the reseam binary at build time; `pairipk_ui.py` writes and hash-verifies it into the cache path before launching reseam, so reseam skips its tempfile path entirely.

## Repository layout

| Path | Role |
|---|---|
| `pairipk_ui.py` | Local web UI + on-device pipeline (portable mode aware) |
| `pairipk-ui.sh` | Termux launcher for `pairipk_ui.py` |
| `finalize-pairip-apks.py` | Generic CLI finalizer/diff/verifier |
| `apk_merge.py` | Split-to-single APK merge and manifest split-attribute removal |
| `arsc_merge.py` | Pure-Python binary `resources.arsc` merger |
| `apks2apk.py` | Convert an already-patched `.apks` to a single `.apk` |
| `apksign.py` | Pure-Python APK Signature Scheme v2 + v3 signer/verifier |
| `axml_edit.py` | Surgical binary-XML editor: strips nested pairip components, reads `uses-sdk` min SDK |
| `integrity_scan.py` | Play Integrity / SafetyNet local-check scanner + fixed-width in-place DEX patcher |
| `gdiff.py` | GDIFF wrapper (`make`/`verify`) for IdentityCrisis assets |
| `pdelta.c`, `pdelta` | Native GDIFF delta maker compatible with `GDiffPatcher` |
| `tagfree.c`, `libtagfree.so` | Android heap-tag / `prctl` LD_PRELOAD shim |
| `reseam-files/` | Fixed IdentityCrisis bundle, trust key, signing key/cert (`.pk8`, `.der`, `.jks`) |
| `portable-app/` | Standalone Android APK sources and reproducible builder |
| `portable-app/build_apk.py` | Stages runtime, builds wrapper dex/apk, signs output |
| `portable-app/gen_icon.py` | Generates the launcher icons (adaptive + legacy PNGs) into `portable-app/res/` |
| `portable-app/res/` | Launcher icon resources (mipmap densities, adaptive XML, background color) |
| `portable-app/src/com/pairipk/portable/MainActivity.java` | Launcher, payload extraction, env setup, WebView UI |
| `portable-app/libandroid-spawn/` | Vendored Termux `posix_spawn` (16 KB-aligned rebuild) |
| `portable-app/AndroidManifest.xml` | Portable app component + permissions |
| `tools/Pk8ToJks.java` | Exports the PKCS#8 key + cert into a JKS keystore |
| `termux-reseam.md` | Full Termux reseam runbook |
| `instructions.md` | Detailed MT Manager + finalizer reference |
| `manual-patching.md` | Manual PairIP / IdentityCrisis internals and patch mechanics |
| `SHA256SUMS` | Checksums for core distribution files |

Development artifacts (`baseline-work/`, `portable-app/build/`, `__pycache__/`, `delta-lib/`, `deltatool/`, `patch_baseline.py`, `DeltaTool.java`, `test-none.*`) are working/reference files and not required by the normal portable or Termux pipeline.

## Building the portable APK

Building the portable app requires an Android/Termux environment with:

- Python 3.14 with the Termux prefix (`PREFIX`, default `/data/`)
- OpenJDK 21 (for `javac`, `java`, `jlink`) and `d8.jar`
- `aapt2`, `zipalign`, and `/system/framework/framework-res.apk`
- The reseam 1.8.2 termux arm64 binary (override with `RESEAM_SRC=/path/to/binary`)

Build:

```sh
python3 portable-app/build_apk.py
```

The builder:

1. Stages the trimmed CPython runtime, patcher scripts, reseam, bundle, `libtagfree.so`, `pdelta`, `zipalign`, and libs.
2. Rebuilds `libandroid-spawn.so` from the vendored Termux source with 16 KB `PT_LOAD` alignment.
3. Extracts the embedded `runtime.jar` from the reseam binary by EOCD/central-directory geometry and verifies its SHA-256.
4. Rewrites ELF `DT_RUNPATH` strings to `$ORIGIN`-relative paths so no host/Termux path is referenced.
5. Jlinks a trimmed Java 21 JRE — `java.base` plus `jdk.crypto.ec` so apksig can verify EC/EdDSA-signed APKs (`--compress=zip-6`).
6. Regenerates the launcher icons (`gen_icon.py`) into `portable-app/res/`, compiles them with `aapt2 compile --dir`, and links the manifest + resources with `aapt2 link`.
7. Compiles `MainActivity` against the android stubs, dexes with d8, adds `classes.dex` + `assets/payload.zip` to the linked APK, aligns with `zipalign -f -P 16 4`, and signs with `apksign.py` (v2 + v3).
8. Generates the payload marker from script/bundle/jar hashes and `portable-app/payload-version.txt`.

To regenerate the JKS keystore from the PKCS#8 key + cert:

```sh
javac tools/Pk8ToJks.java -d tools
java -cp tools Pk8ToJks reseam-files/patched.pk8 reseam-files/patched.der \
    reseam-files/patched.jks reseam pairipk
```

When changing the payload or `MainActivity` extraction logic, bump both `payload-version.txt` and `PAYLOAD_VERSION` in `MainActivity.java` so installed copies re-extract the runtime on upgrade. Update `versionCode` / `versionName` in `AndroidManifest.xml` for each release.

## Verification

```sh
# CLI structural verification (signatures, alignment, deltas)
python3 finalize-pairip-apks.py --verify-only target-final.apks --original target.apks

# Component signature/certificate and alignment checks
apksigner verify --verbose --print-certs --min-sdk-version 24 base.apk
zipalign -c -P 16 4 base.apk
```

The portable v1.5 payload was validated on host against `Mojo_3.32.1.apks` (package `video.mojo`, Pairip + Play-managed VM key, 5 components), in both host and `PAIRIPK_PORTABLE=1` mode:

- `prepare_reseam_input` stripped the nested `com.pairip.vmencryption.KEY_IMPORT_SERVICE_VERSION` meta-data (66224 → 66124 bytes) and re-signed the base; reseam then ran `removePairip` (23 methods neutralized), `identityCrisis` and `spoofApkFileAccess` with `failed=0`.
- Finalize produced `Mojo_3.32.1-patched.apks` (297,430,641 bytes) and the merged `Mojo_3.32.1-patched.apk` (152,984,440 bytes); base and all four splits verified against one signer, `zipalign -P 16 4` passed, and base/config/single-APK delta reconstruction reported `equal=true`.
- `split_templates.apk` carries no `uses-sdk` of its own, so verification now runs at the package min SDK (32) instead of the apksigner fallback of 1, which would demand a JAR/v1 signature the platform does not require for `targetSdk 36`.

Earlier v1.4 payload validation on host with a clean environment and no `LD_LIBRARY_PATH`:

- Fresh payload extraction and deliberate dangling cache symlink at `$TMPDIR/reseam/1.8.2/<hash>/runtime.jar`; pre-staging replaced it with the verified jar.
- reseam completed baseline generation in ~9.8 s, loaded the bundle, and produced the edited-base handoff.
- Finalize produced both `target-patched.apks` and `target-patched.apk`; all components verified v2 + v3 with the expected signer, `zipalign -P 16 4` passed, and both download endpoints returned HTTP 200.
- The v1.4 APK itself verifies v2 + v3, passes `zipalign -c -P 16 4`, and reports package `com.pairipk.portable` version 1.4 / versionCode 5.
- The v1.5 APK itself verifies v2 + v3, passes `zipalign -c -P 16 4`, and reports package `com.pairipk.portable` version 1.5 / versionCode 6.
- The v1.6 APK itself verifies v2 + v3, passes `zipalign -c -P 16 4`, and reports package `com.pairipk.portable` version 1.6 / versionCode 7.
- The v1.7 APK itself verifies v2 + v3, passes `zipalign -c -P 16 4`, and reports package `com.pairipk.portable` version 1.7 / versionCode 8.
- The v1.8 APK itself verifies v2 + v3, passes `zipalign -c -P 16 4`, and reports package `com.pairipk.portable` version 1.8 / versionCode 9.
- The v1.9 APK itself verifies v2 + v3, passes `zipalign -c -P 16 4`, and reports package `com.pairipk.portable` version 1.9 / versionCode 10 / payload version 9.

The portable v1.6 change: the jlinked JRE now carries `jdk.crypto.ec` (SunEC, +109 KB). Reproduced on host with an EC P-256-signed APK: the v1.5 JRE (`java.base` only) failed inside `spoofApkFileAccess` → `Malformed public key: java.security.NoSuchAlgorithmException: EC KeyFactory not available`; the v1.6 payload JRE lists `jdk.crypto.ec@21.0.13.1` and patches the same APK with `failed=0`.

The portable v1.7 change fixes the Play Store redirect on Play-managed PairIP VM apps. Root cause: `removePairip` leaves the manifest `android:appComponentFactory="com.pairip.vmencryption.KeyImportAppComponentFactory"`; without the Play-managed VM key that factory starts a placeholder activity that asks Play for the key. `prepare_reseam_input` now rewrites the factory to `androidx.core.app.CoreComponentFactory` before re-signing, `removePairip` runs with `killVM=true`, and `dex_patch.py` rewrites the 16 surviving PairIP reflection stubs (which would otherwise NPE invoking a null `java.lang.reflect.Method`) in place. Validated end-to-end on host against `Mojo_3.32.1.apks`: manifest `application` is `video.mojo.app.App` with the stock factory, no `com.pairip.*` components remain, 16/16 stubs patched with valid dex checksums, and both the `.apks` and merged single `.apk` verify v3 and pass `zipalign -P 16 4` with byte-exact IdentityCrisis reconstruction (`equal=true`).

The portable v1.8 change fixes the Mojo crash-on-start after v1.7. Two causes: (1) `apk_merge.py` only copied split `res/` and `lib/` entries, dropping all 3,591 split assets (`assets/mojo_data/*` templates/effects/fonts and `assets/musics/*`, ~144 MB raw); the single APK now merges split `assets/*` and other non-manifest payloads too. (2) The `App.onCreate` PairIP stub had been replaced with only `invoke-super Lmg6.onCreate()`; `dex_patch.py` now also performs `iget-object v0, App.f` and `invoke-virtual Lnl8.a()` inside the 16-unit budget, restoring `Nope.init`/engine initialization after Hilt field injection. Validated end-to-end on host against `Mojo_3.32.1.apks`: merged single APK has 6,207 entries including all 3,591 split assets, `App.onCreate` is `invoke-super` + `App.f` + `Lnl8.a()` + `return-void`, 16/16 stubs patched, v3 signature and `zipalign -P 16 4` pass, and IdentityCrisis reconstruction is `size=83578912 crc=26eee3c equal=true`.

The portable v1.9 change adds the **Signing key** card and `/api/signing-key*` endpoints. The active signer resolves to `keys/custom.pk8` + `keys/custom.der` when both files parse and match, otherwise the bundled default key. `apksign.py` now accepts both EC P-256 and RSA PKCS#8/DER pairs. Finalize snapshots the active key/cert into the job work directory and passes that same pair to base, split, and merged-single APK signing, so a key import/reset during signing cannot create mixed signers; the merged builder also rejects a single-vs-base certificate mismatch. Host checks covered: default fingerprint `2f08fb07…e570f7`, import of the bundled EC pair into an isolated `PAIRIPK_KEYS_DIR`, rejection of a mismatched pair, HTTP GET/import/reset behavior, EC and RSA temporary APKs signed through `sign_apk()`/`apksign.py`, external `apksigner verify` v2+v3 for both key types, and the packed payload containing the new UI/API, RSA signer, and snapshot wiring. The RSA test key was a JDK-generated 2048-bit key exported to PKCS#8/DER. The Mojo patch/delta path is unchanged from v1.8; key resolution, signing propagation, signer key-type support, and UI/API surface were added.

The v1.9.3 change adds Play Integrity local-check auto-detection and verifier-safe in-place DEX patching (`integrity_scan.py`) wired into the UI and finalize pipeline with an **Auto / Force on / Off** selector (`pi=auto|force|off`). Scan runs read-only on the reseam baseline and renders a summary plus evidence sites in Step 3; patching runs on a fresh work copy of the attached edited base at finalize, and both `build_unsigned_base` and `build_single_apk` consume that patched work copy while GDIFF deltas still reconstruct the pristine original base. Validated on-device: ART `-Xverify:all` suites for `orig`/`auto`/`force` (`token()` byte-identical, backend token upload unchanged, `bothBlock`/`bothZero` never patched, sparse-switch + payload + `&&` fixtures patched only in auto/force, second run idempotent with `patched=0`), baksmali clean disassembly, HTTP `pi` validation/override tests, full `finalize_thread` for `.apk` (`off`/`auto`/`force`) and `.apks` + merged single APK (all delta reconstructions `equal=true`, single DEX identical to patched `.apks` base DEX, canonical `libIdentityCrisis.so` and config assets preserved, user MT edits kept, shared cert `2f08fb07…e570f7`), and read-only scans/temp-copy patches on Rollies, Mojo, Easy Urdu (`sdk_only`, 0 patches) and SIS SED / two `original.apk` uploads (`none`, 0 sites). The rebuilt portable APK reports version 1.9.3 / versionCode 13 / payload version 12 and bundles `app/integrity_scan.py`.

The v1.9.2 fix handles APKs whose dex contains more than one no-argument `()Z`/`()String` method referencing `com.android.vending` outside `com.pairip` (for example `installreferrer`, GMS, or analytics SDK checks). reseam's `removePairip.spoofInstaller` requires exactly one match and otherwise throws `Pairip: multiple installer checks returning`, aborting the job before `removePairip` runs. The job now detects that specific failure and retries with `removePairip.spoofInstaller=false`; `removePairip` still neutralizes 21 PairIP methods and restores the stock `Application` class. Validated on `ROLLIES_1.0.37 (2).apks`: patch reached `await_edit`, and finalize built both split `.apks` and the merged single APK with base/split/single delta reconstruction `equal=true`, matching signer SHA-256 `2f08fb07…e570f7`, and v2/v3 verification. The rebuilt portable APK reports version 1.9.2 / versionCode 12 / payload version 11.

The v1.9.1 compliance release adds the root AGPL-3.0 `LICENSE`, project `NOTICE`, verbatim upstream/third-party notices in `THIRD_PARTY_NOTICES.md`, AGPL/SPDX headers on first-party source files, an in-app **License, source & third-party notices** card, and local `/legal/license`, `/legal/notice`, and `/legal/third-party` routes. The portable payload packages those legal texts plus CPython/libandroid-spawn/libandroid-support licenses and the jlinked JRE `legal/` directory. The rebuilt APK reports version 1.9.1 / versionCode 11 / payload version 10, verifies v2+v3, passes `zipalign -c -P 16 4`, and contains all required legal files in `assets/payload.zip`.

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `INSTALL_FAILED_UPDATE_INCOMPATIBLE` | Installed app has a different signing key. Uninstall the existing app first; same-key patched builds can update in place. |
| `edited base is missing baseline entries` | Edited the pristine base instead of the baseline, or MT Manager dropped entries. Re-extract from the baseline APKS and redo. |
| `assets/IdentityCrisis cannot be rebuilt` / CRC mismatch | Bytes before the `assets/IdentityCrisis` entry changed after delta generation. Start from the baseline, let the finalizer regenerate the delta, and do not re-align after replacement. Clear app data on device. |
| `unsupported baseline layout: assets/IdentityCrisis must be the last entry` | Baseline was not produced by reseam/IdentityCrisis or its IC suffix was reordered/edited. Rebuild the baseline. |
| `Class not found: Landroid/app/Application;` during reseam | Stock identity-crisis bundle used. Use `reseam-files/identity-crisis-patched.reseam` with its matching `bundle-signing.pub`. |
| `Error: failed to load bundle` in reseam | Check `--bundle` and `--trust`; in portable mode check the job log for `RESEAMDIAG` cache/environment lines and the tagfree log. Since v1.3 the runtime jar is pre-staged automatically. |
| `invalid or removed XML element` from `removePairip` | A pairip component is nested inside another pairip component, so the parent is deleted before the child. Since v1.5 `prepare_reseam_input` strips those nestings from the base manifest before reseam runs. |
| `the VM is encrypted with a key only Google Play imports` | The app uses Play-managed Pairip VM encryption; `pairipVmIntegrity` refuses to keep such a VM. Since v1.5 the pipeline detects `isEncryptionKeyPresent` and patches with `removePairip` + `identityCrisis` + `spoofApkFileAccess` instead. |
| `apksigner verify failed … Missing META-INF/MANIFEST.MF` | The component (e.g. `split_templates`) declares no `uses-sdk`, so apksigner falls back to min SDK 1 and demands a JAR/v1 signature. Since v1.5 verification uses the package's min SDK from the base manifest. |
| `EC KeyFactory not available` / `Malformed public key` in `spoofApkFileAccess` | The app is signed with an EC/EdDSA key and the bundled JRE lacked SunEC. Since v1.6 the JRE includes `jdk.crypto.ec`; update the portable app and clear its data so payload version 11 re-extracts. |
| `JVM error: JVM library not found` | Portable mode: bundled JRE missing or not extracted; reinstall/clear app data so payload version 11 re-extracts. Termux: install OpenJDK 21 and check `JAVA_HOME`. |
| `Import failed: invalid EC P-256/RSA .pk8/.der pair` | The standalone signer requires an unencrypted EC P-256 or RSA PKCS#8 DER key and matching X.509 DER certificate. Convert PEM/JKS/PKCS#12 material to `.pk8` + `.der`; encrypted PKCS#8 keys must be decrypted first. |
| reseam fails at `load_bundles` on Android | `libtagfree.so` not preloaded, or preload path wrong. Portable mode sets it via `main_env()`; verify the job log and `TAGFREE_LOG`. |
| `could not locate universal-patches.jar` | Keep `reseam-files/identity-crisis-patched.reseam` next to the finalizer, or pass `--jar` to an extracted `universal-patches.jar`. |
| `signing key not found` / `signing certificate not found` | Keep `reseam-files/patched.pk8` + `patched.der` next to the finalizer, pass `--key` + `--cert`, or import a valid pair in the UI. A broken imported pair is ignored in favor of the default; use **Restore built-in key** to delete it. |
| `edited base adds root-level dex 'foo.dex'` | Rename to a `classesN.dex` slot or pass the external dex with `--add-dex`. |
| `not a valid dex file` / `64K limit exceeded` | Invalid or oversized dex payload; rebuild with a valid `dex\n` header and ≤65535 method IDs. |
| `cannot execute: required file not found` / wrong ELF | Wrong reseam asset ABI. Download the `termux-*` asset matching `uname -m`; Termux builds do not run on desktop Linux. |
| Portable app stuck before UI / extraction issue | Check in-app diagnostics (Android release/SDK, ABI, runtime listing, `logcat` tail); ensure arm64-v8a device and free storage. |
| Patched app opens Play Store / "download from Play" dialog on launch | Play-managed PairIP VM app patched before v1.7: the manifest still pointed at `KeyImportAppComponentFactory`. Re-run with v1.7; for such apps the pipeline now rewrites `appComponentFactory` to `androidx.core.app.CoreComponentFactory`, enables `killVM=true`, and patches the reflection stubs. |
| App launches but patched app crashes / white screen | Fixed in v1.8 for merged single APKs: copy split `assets/` (e.g. Mojo `assets/mojo_data/*`, `assets/musics/*`), and restore `App.onCreate` Nope init. Earlier single APKs lacked all split assets and app init; rebuild with v1.8. If still crashing, install splits via SAI/MT Manager, clear app data, and check `logcat` around launch. |

## License and Section 7 notices

PairIP Patcher source code is licensed under the **GNU Affero General Public License v3.0 or later** (`AGPL-3.0-or-later`). The full text is in [`LICENSE`](LICENSE), and copyright/attribution notices are in [`NOTICE`](NOTICE).

This project distributes and invokes Reseam and Identity Crisis material. Their upstream AGPL notices and AGPL Section 7 additional terms are preserved in [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) and [`third-party/`](third-party/). In particular, downstream copies and modified versions must preserve the upstream author attributions, must not present modified works as the original Reseam or Identity Crisis release, and receive no trademark rights to those names or logos. PairIP Patcher/PairIPK Studio is an independent workflow, packaging, UI, signing, merging, and DEX-patching work; the upstream names are used only to identify provenance and compatibility.

The portable web UI includes a **License, source & third-party notices** card and local `/legal/license`, `/legal/notice`, and `/legal/third-party` routes so the Appropriate Legal Notices are available from the running app. The portable payload also includes `LICENSE`, `NOTICE`, `THIRD_PARTY_NOTICES.md`, runtime license files, and the jlinked JRE `legal/` directory.

## Notes

- `PairIP-Patcher` does not contain app-specific dex or manifest patch logic; those edits belong in MT Manager, an overlay directory, or `--add-dex` files.
- After finalize, test **both** the patched `.apks` and the merged single `.apk`. Real-world results vary by app: sometimes one output works while the other does not, so keep the build that runs correctly on your device.
- The `pairipVmIntegrity` path keeps the PairIP VM operational. Apps whose VM encryption key is Play-imported (`KeyStoreManager.isEncryptionKeyPresent`) cannot run from a sideloaded build.
- The signing key pair in `reseam-files/` sets the certificate for all patched builds. Keep it safe and consistent; changing it requires uninstalling old patched builds.
- `identity-crisis-patched.reseam` is identity-crisis 1.9.0 with only the missing-Application `attachBaseContext` hook skipped (`FIXER_REV=vm-integrity-attach-skip-1`), signed with the included trust key.

## Documentation index

- [`termux-reseam.md`](termux-reseam.md) — full Termux reseam setup and runbook
- [`instructions.md`](instructions.md) — MT Manager + finalizer reference, overlay rules, failure modes
- [`manual-patching.md`](manual-patching.md) — manual PairIP / IdentityCrisis internals, manifest/dex hooks, delta and signing rules
- [`portable-app/README.md`](portable-app/README.md) — standalone app details and rebuild notes

## Credits

- [reseam](https://github.com/arghya339/reseam) v1.8.2 and the universal PairIP patches
- identity-crisis 1.9.0
- `com.nothome.delta` GDIFF format compatibility
- Termux `posix_spawn` implementation (BSD-2-Clause, vendored under `portable-app/libandroid-spawn/`)
- Bundled Python and OpenJDK runtime components retain their respective licenses
