# Re-audit part 6: the two binaries nobody had disassembled

8 August 2026. Closing the last two admitted gaps: `mosey_server`, which had been inventoried but
never disassembled, and `liblivephoto_puller_jni.so`, which had been characterised but never read.

---

## 1. `mosey_server`: the AIDL boundary, fully characterised

209,128 instructions, 1,484 functions recovered from `.eh_frame`. The bulk is Rust standard
library, `regex-automata` and Unicode tables. The security-relevant surface is small and is now
read end to end.

### 1.1 Service registration

`0x81b78` performs the registration:

```
0x81bfc  adr x1, #0x824a0          ; onCreate
0x81c04  adr x2, #0x821a8          ; onDestroy
0x81c0c  adr x3, #0x821fc          ; onTransact
0x81c14  bl  AIBinder_Class_define ; descriptor "com.google.android.moseyservice.IMoseyService"
0x81c34  adr x1, #0x82398
0x81c3c  bl  AIBinder_Class_setOnDump
0x81c44  adr x1, #0x82268
0x81c4c  bl  AIBinder_Class_setHandleShellCommand
```

`0x12fca8` starts the service: `AIBinder_new` → `markVintfStability` →
**`AIBinder_setRequestingSid(binder, 0)`** → `AIBinder_setInheritRt(binder, 0)` →
`AServiceManager_addService` → `ABinderProcess_joinThreadPool`.

### 1.2 The interface is three methods

`onTransact` at `0x821fc` is a 27-instruction trampoline: `AIBinder_getUserData`, then straight
into the dispatch at `0x825e0`. The dispatch switches on the transaction code:

| code | handler | vtable slot | what it is |
|---|---|---|---|
| **1** | `0x8279c` | `[x25+0x70]` | **start**: deserialises a large config struct via `0x824b4` |
| **2** | `0x82684` | `[x25+0x78]` | **stop**: returns a bool |
| **3** | `0x826a8` | `[x25+0x80]` | **update**: deserialises a config struct via `0x82fd4` |
| `0xFFFFFF` | `0x82630` | `[x25+0x88]` | `getInterfaceVersion`, standard AIDL meta-transaction |
| `0xFFFFFE` | `0x82754` | `[x25+0x90]` | `getInterfaceHash`, standard AIDL meta-transaction |

Anything else returns `UNKNOWN_TRANSACTION`. This matches the FFI exports `mosey_start_5`,
`mosey_stop`, `mosey_update`.

### 1.3 The finding: the service performs no caller authorisation at all

This closes the notebook's **Q6**, which recorded the AIDL surface as *"a local
privilege-escalation surface to characterise, not yet a finding"*.

Three independent facts, each read from the binary:

1. **`AIBinder_setRequestingSid(binder, false)`** at `0x12fdd8`. The second argument is `wzr`.
   The service explicitly tells binder **not** to supply the caller's SELinux context, so it
   cannot inspect it even in principle.
2. **No calling-identity API is imported.** The full dynamic symbol table is 74 entries and
   every one is called. `AIBinder_getCallingUid`, `AIBinder_getCallingPid`,
   `AIBinder_getCallingSid` and `AIBinder_isHandlingTransaction` are **not among them.**
3. **The dispatch contains no check.** `onTransact` goes from `AIBinder_getUserData` to the
   transaction-code switch to the vtable call. There is no comparison against a UID, a PID, a
   package name or a permission anywhere in the 364-instruction dispatch or the 27-instruction
   trampoline.

**So every access-control decision for this interface is delegated entirely to SELinux policy and
the servicemanager's `add_service`/`find_service` rules. The daemon itself has no defence in
depth whatsoever.**

What that buys an attacker who can reach the interface, from the notebook's own protobuf field
recovery (Q6) plus `mosey.rc`: the operating channel set, the country code, the transmit-rate
configuration, and **`peer_signal_min_threshold` / `peer_master_signal_min_threshold`** (the only
anti-spoofing control in the entire stack) on a process running as `system` with
`capabilities NET_ADMIN NET_RAW`.

### 1.4 What this is not

**It is not a demonstrated vulnerability.** Whether anything untrusted can reach
`IMoseyService/default` depends on the SELinux policy and the service permission, which we have
never captured: `mosey_selinux.txt` is zero bytes and `/proc/987/attr/current` was never taken.
On a normally configured device the answer is very likely no.

State it as: *the service implements no authorisation of its own; the entire control boundary is
external policy that we did not verify.* That is accurate, it is a real observation about the
architecture, and it does not overclaim. It also makes the one uncaptured command genuinely
worth running:

```
adb shell su -c 'cat /proc/987/attr/current'
adb shell su -c 'grep Cap /proc/987/status'
```

### 1.5 Two further reachable surfaces, recorded not claimed

`setOnDump` (`0x82398`) and `setHandleShellCommand` (`0x82268`) are both installed. Both are
generic Rust-binder trampolines that marshal `argv` into a `&[&str]` and call through the vtable.
The FFI library exports `mosey_dump`, and the daemon carries `DumpPeers`, `DumpCurrentMaster`,
`DumpStats`, `Master node:` and `Synthetic SR TLVs:` strings. So `dumpsys` and `cmd` reach a live
peer-table dump. That is a diagnostic surface, normally shell-only, and it is the mechanism the
notebook wanted for testing peer-table growth (Q4). Worth using, not worth reporting.

### 1.6 Coverage statement

Read end to end: the registration function, the service start function, `onTransact`, the
364-instruction dispatch, the dump and shell-command trampolines, and the PLT/import table in
full. Not read: the Rust standard library, `regex-automata` and the Unicode tables, which make up
the large majority of the 209k instructions and contain no Mosey logic. That is a deliberate
scoping decision, stated so it is not mistaken for completeness.

---

## 2. `liblivephoto_puller_jni.so`: disassembled

4,430 functions recovered from `.eh_frame`, 100,032 instructions, 192 KB of `.rodata`.

### 2.1 What it actually is

Google's own code is three files: `location/nearby/protocolx/livephoto_puller/src/img.rs`,
`.../qt.rs` and `.../qt/decoders.rs`. Everything else is vendored:

| crate | version | role |
|---|---|---|
| `little_exif` | v0.6 | EXIF read/write across JPEG, PNG, TIFF, WebP, HEIF, JXL |
| `mp4box` | v0.6 | MP4 / ISOBMFF box parsing |
| **`miniz_oxide`** | **v0.8** | **DEFLATE inflate**, a second decompression path, used for PNG `zTXt`/`iTXt` |
| `jni` | v0.22 | the JNI bridge |

Purpose confirmed from its own strings: it writes `com.apple.quicktime.content.identifier` into
QuickTime metadata and an Apple MakerNote Content Identifier into image EXIF, which is what pairs
a Live Photo's still with its video.

### 2.2 Entry points and call structure

Exactly two exported JNI functions, each a 9-instruction trampoline into a 25-instruction wrapper
and then the real implementation:

```
Java_..._writeImageContentId  -> 0x59014 -> 0x599f4   (image path)
Java_..._writeVideoContentId  -> 0x58ff0 -> 0x59b38   (video path)
```

Reached from the app at `Lbqz;->a[1212]` via `Lbly;->a(File, File, Continuation)`, i.e. on the
receive path after CPIO extraction.

### 2.3 The panic surface, measured

Panics **abort**: `abort` is imported and there is no unwinding path out of the library. Panic
*message* strings are stripped: zero occurrences of `panicked at`, `index out of bounds`,
`called Result::unwrap() on an Err value`, but the `Location` records for the four Rust source
files are present, so panic sites exist and are simply silent.

Walking the call graph upward from the abort shim at `0x072380`:

| hops from abort | functions that can reach it |
|---|---|
| 1 | 1 |
| 2 | 2 |
| 3 | 12 |
| 4 | 16 |
| 5 | 13 |
| 6 | **fan-out to 47+** |

36 distinct functions reach the abort machinery within five hops, and the sixth level fans out.
That is a broad panic surface sitting directly behind attacker-supplied container parsing.

### 2.4 Assessment, stated at the strength the evidence supports

**What is established.** An unauthenticated AirDrop sender chooses the bytes that this library
parses. It parses HEIF/AVIF box structures, PNG chunks including compressed text, WebP RIFF,
JPEG, TIFF, JXL and MP4 boxes, and it rewrites files in place, growing them where needed
(`ftruncate64`, `lseek64`, `readv`, `write` are all imported). Malformed input reaching a panic
aborts the process, silently.

**What limits it.** Rust, so the class is denial of service, not memory corruption. And (a
correction to how I framed this in part 2) the process is **`com.google.android.mosey` running
as `u0_a260`, an ordinary application UID**, not the `system`-privileged daemon. Killing it kills
the Quick Share app, not a system service. That is materially less severe than "a crash in a
privileged process" and the paper must not imply otherwise.

**What is not established.** I have not demonstrated a single crash. No input was constructed, no
fuzzing was done, and fuzzing is out of scope for this project. The correct claim is *an
unexamined native parsing surface exists on the receive path, with a measured panic-to-abort
reachability graph*, not *a vulnerability*.

**The one thing worth doing cheaply.** `miniz_oxide` inflate is compiled in and reached from PNG
text chunks. We already have an unbounded-decompression finding in the Java layer (C2). Whether
this second, native inflate path carries a size cap is a bounded question and would either
strengthen C2 into a two-implementation pattern or close it. It is a targeted read, not a fuzzing
campaign.

### 2.5 Negative results worth keeping

- **32 dynamic imports, every one libc.** No `socket`, `connect`, `recv`, `send`, `dlopen`,
  `system`, `popen`, `execve` or `fork`. The library cannot reach the network or spawn anything.
- Build identity: `rustc 1.96.0-nightly (bcf3d36c9 2026-03-19)`, Android clang 21.0.0, BuildID
  `3dd3cfede1330902719d8a950481ec7d`.

### 2.6 Coverage statement

Read: the ELF structure, all 4,430 function boundaries, the complete import table, both JNI entry
points and their wrappers, the abort-reachability graph, and the crate inventory from vendored
source paths. **Not read: the 100,032 instructions of parsing logic themselves.** Auditing
`little_exif`, `mp4box` and `miniz_oxide` line by line is a separate piece of work and I am not
going to claim it by implication.
