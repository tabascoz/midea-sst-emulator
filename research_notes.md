## Addendum (2026-12-29): per-device key uniqueness — license region evidence

Checked the stock dump (`sk105_stock_firmware_dump.bin`, sha256 b6be3a5a…) license regions:

- **Factory region @0x1EC000**: contains a high-entropy blob (`bb cf 1a b0 b1 04 5a 07 …`) —
  this is the **AES-encrypted license blob**. key1 is NOT stored in plaintext anywhere in the
  dump; it is ciphertext until the license AES key is reversed.
- **Operation region @0x1EF000**: essentially all 0xFF (empty) — this stock unit was never
  provisioned/paired, or the OP area is written post-pairing.
- **87.2% of 0x1E0000–0x200000 is 0xFF** (erased flash).

### Implications
1. **key1 is per-device by design.** The SST handshake is mutual device authentication: the
   cloud RSA-encrypts `[key1 | session_key]` to the device's public key; the device compares
   the decrypted plaintext[:16] against its OWN stored key1. A shared/global key1 would let
   anyone emulate the cloud for every unit — defeats the purpose. Different physical dongles
   get different key pairs + key1 at provisioning. Probability of two devices sharing key1 ≈ 0
   (unless Midea derives it from a public identifier — unverified hypothesis; a 2nd-device dump
   would settle it empirically).
2. **"The key inside the decompiled firmware" is not testable as-is:**
   - It's encrypted at rest (the 0x1EC000 blob), so there is no readable 16-byte value to try.
   - Even decrypted, it belongs to the *stock-dump unit*, not to ar_escritorio (.60). .60's
     firmware would reject a response whose plaintext[:16] ≠ .60's own key1.
   - The response must also be RSA-encrypted with **.60's own public key** (that part IS
     available for free: the hello request carries it in plaintext).
3. **What extracting key1 actually requires:** UART download-mode dump of the target dongle
   (ltchiptool flash read realtek-ambz2) → reverse the license AES decryption (open question:
   is the AES key a hardcoded firmware constant or runtime-derived?) → decrypt the blob →
   key1 + device key pair fall out. Per device.
4. **Cheap uniqueness test if ever needed:** dump device A, extract key1_A, then answer
   device B's hello with key1_A — if B rejects (as expected), uniqueness is confirmed
   empirically. Only worth doing once the license-AES reversal is already working.

---

## Addendum: Offensive Code Tracking — Deep RE Session (2026-12-30)

### What We Discovered (New Findings)

#### 1. The SST Library is a Pre-Compiled Blob with Its Own Crypto

The SST library lives in the `0x66000-0x70000` code region and has **its own internal implementations** of:
- `sst_hal_aes256_decrypt` / `sst_hal_aes256_encrypt` (calls mbedtls directly)
- `sst_hal_sys_rsa_verify` (mbedtls RSA PKCS1 verify)
- `sst_hal_sys_rsa_decrypt`

These are **NOT platform callbacks** — they are the SST library's own code. The platform provides a HAL vtable at RAM address `0x8c0` (all `0xFF` in the dump = populated at boot), with slots for flash_read, decrypt, encrypt, sha256, etc.

#### 2. License Flash Layout (Complete Map)

| Offset | Size | Content |
|--------|------|---------|
| `0x000000-0x1E80FF` | ~1.9 MB | Code + data |
| `0x1E8100-0x1EAFFF` | ~12 KB | Empty (0xFF) |
| `0x1EB000-0x1EC000` | 4 KB | **Backup license** (AES-encrypted, high entropy) |
| `0x1EC000-0x1EF000` | 3 KB used | **Factory license** (AES-encrypted) |
| `0x1EF000-0x1F0000` | Mostly empty | **OP license** (4-byte header: `55 02 21 01`, rest 0xFF) |

#### 3. License Read Function Architecture

- `FlashMsmartlicenseFactoryRead` at `0x3af98`:
  - Takes `r0` = **key material** (the AES key pointer, passed from SST library via callback)
  - Allocates two 0x1000 buffers
  - Calls HAL decrypt: `0x1e9d8(buf, key_ptr, 0x800)` — decrypts first 0x800 bytes
  - SHA-256 verify at offset 0x7e0 (32-byte hash)
  - Then calls `0x40fb6` with `r0=0x1EC000, r1=buf, r2=0x1000, r3=second_buf`

- `0x40fb6` (license read helper):
  - `r0`=flash_offset, `r1`=buf, `r2`=len, `r3`=key_ptr
  - Calls flash_read via `0xa9338`, then HAL decrypt via `0x1e9d8`

- Three wrappers at `0x41444`, `0x4144e`, `0x41458`:
  - Called via **callback** (not BL) from the SST library
  - Each calls one of the license read functions
  - The SST library passes the AES key when invoking these callbacks

#### 4. HAL Dispatch Stubs

At `0x1e9cc`, `0x1e9d8`, `0x1e9f0`:
```
ldr r3, [pc, #offset]   ; loads vtable base pointer (0x8c0)
ldr r3, [r3, #slot]     ; loads function pointer from vtable
bx r3                    ; jumps to it
```

The vtable at `0x8c0` is all `0xFF` in the dump — it is **RAM**, populated by the platform SDK during boot.

#### 5. XIP Addressing

- Firmware executes in-place (XIP) from flash at base `0x10000000`
- File offset `0x3ae3c` -> XIP address `0x10003ae3c`
- BL instructions target XIP addresses
- String references use PC-relative LDR from literal pools (not absolute pointers)

#### 6. The 16 Product Key Strings

At `0xb9d7e-0xb9f6d`, right before `msmart_license_init`:
- 16 strings, all 32 characters, base62-like (alphanumeric)
- One is all-hex: `2d17ead493793d8bbad77F7F18A43AE3`
- **Tested as AES-256-CBC keys** against the factory license -> all produce random output
- **Conclusion**: These are product identifiers (Midea product keys), NOT license decryption keys

#### 7. sst_init_sap Flow

1. Read MAC address (`[MS]mac: %02x-%02x-%02x-%02x-%02x-%02x`)
2. Validate MAC against license (`[MS_ERR]mac not match`)
3. Get license from backup region (`[MS]get license from bakup region`)
4. Get license from operation region
5. Verify signature (`[MS_ERR]sst sign check fail` / `[MS]verification success %d`)
6. Write license info

#### 8. The Reboot Path is in msmart_cloud.c

- `E_ERR_SST, reboot` — the cloud thread triggers the reboot on SST error
- `connect router too many time %d,begin to reboot` — WiFi connection counter
- `reboot_reason:%d` — logged with a reason code
- The reboot is NOT in a separate watchdog — it's the cloud thread's error handler

#### 9. Cloud Key Log Upload

- `msmart_cloud_key_log_upload` — uploads key log to cloud
- `upload key log failed` / `upload key log ok`
- The device **sends key material to the cloud** during normal operation
- Potential attack: intercept this upload (requires MITM on :443 after successful handshake)

#### 10. msmart_info Structure

- `g_msmart_info.sha256:` — SHA-256 of the msmart info structure
- `flash_msmart_info_write` / `mas_flash_msmart_write` — persistence
- `info miss,rewrite msmart_info` — recovery path

### Offensive Attack Vectors (Re-Ranked)

#### Vector 1: Physical UART Debug Logging (STILL BEST)
- Firmware has `decrypted key1 session:` and `key1 from cloud packet` debug strings
- AT command `ATS@=5,0` sets debug level to 5 (MAS_LOG_DEBUG)
- Connect to log UART pins (shared with JTAG)
- Trigger cloud connection -> read key1 from debug output
- **Requires**: physical access, UART adapter, ~30 min
- **Risk**: LOW (read-only)

#### Vector 2: Flash Dump + SST Library RE
- Dump flash via download mode (A0 pin)
- Disassemble the SST library blob (`0x66000-0x70000`)
- Find where the AES key is loaded before calling the license read callback
- Decrypt the license region -> extract key1
- **Requires**: physical access, download mode, deep RE skills
- **Risk**: MEDIUM (flash dump is read-only)

#### Vector 3: Firmware Patching (Remove Reboot Counter)
- Patch `E_ERR_SST, reboot` path or counter threshold
- Flash patched firmware back via download mode
- **Requires**: physical access, download mode
- **Risk**: HIGH (secure boot might block it, but likely recoverable)
- **Probability**: ~70-80% (secure boot likely off on production units)

#### Vector 4: JTAG/SWD Debug Interface
- `[MISC Wrn]Pin conflic: JTAG with Log UART` — JTAG pins exist
- If accessible: halt CPU during license decryption, read RAM for key1
- **Requires**: physical access, JTAG adapter
- **Risk**: MEDIUM

#### Vector 5: LAN Protocol Fuzzing (Port 6444) — UNEXPLORED
- The msmart-ng LAN protocol has authentication (token/key)
- Possible memory corruption or info leak in packet parsers
- Could leak key1 or bypass auth entirely
- **Requires**: network access, fuzzing tools
- **Risk**: LOW (network-only, no hardware)
- **Status**: Completely unexplored

#### Vector 6: Cloud Key Log Interception
- `msmart_cloud_key_log_upload` sends key material to cloud
- MITM the :443 connection to capture this upload
- **Requires**: network position (DNS override + relay, which we already have!)
- **Risk**: LOW
- **Status**: We captured 48 hello requests but never saw the key log upload

### What Doesn't Work (Confirmed)

| Vector | Why It Fails |
|--------|-------------|
| Type-15 Error Indicator | Only for LAN/session packets, not cloud hello |
| Buffer overflow | Parsers bounds-checked -> watchdog reset |
| BLE -> key1 | Separate subsystem, no SST/license path |
| Brute-force key1 | 128-bit random, infeasible |
| Product keys as AES keys | Tested all 16 -> all produce random output |
| Static analysis alone | AES key is inside SST blob, needs dynamic or deeper RE |
| :28443 SST relay | Regular splits use :443, not :28443 |

### Remaining Unknowns

1. Where exactly is the license AES key in the SST library?
2. Is secure boot actually enabled on production units?
3. Is the firmware encrypted? (dump's high entropy at offset 0)
4. Can the AT command interface be accessed at runtime?
5. What UART pins/baud rate for debug output?
6. Does the LAN protocol (port 6444) have exploitable parsers?

### Recommended Next Steps (Ordered by Cost/Reward)

1. **Flash dump one unit** via download mode -> check secure boot, examine license regions
2. **UART test** -> connect to log UART, enable debug, trigger cloud connection, read key1
3. **LAN fuzzing** -> fuzz port 6444 for info leaks (no hardware needed!)
4. **Deep RE of SST blob** -> disassemble 0x66000-0x70000, find the AES key
5. **Firmware patch** -> remove reboot counter, test on one unit

---

## Addendum: Vector 5 & 6 Investigation (2026-12-30)

### Vector 5: LAN Protocol (Port 6444) -- PROVEN

#### What We Achieved
- **Full LAN access to ar_escritorio from the test host** using msmart-ng 2026.11.1
- Authentication succeeded with token+k1 extracted from HA config_entries
- Device state queried: Power=ON, Target=23C, Indoor=27C, Outdoor=10C, Fan=80%, Mode=Cool
- **Device allows multiple concurrent connections** (HA + test host simultaneously)

#### Credentials Extracted (ALL 10 devices)
- All midea_ac config entries have token (64 bytes) and k1 (32 bytes)
- Devices: .11, .12, .13(Sala), .14, .15, .60(ar_escritorio), .61, .62, .72, .107
- k1 is the LAN authentication key (CONF_KEY = "k1" in the custom component)
- Token is sent as HANDSHAKE_REQUEST payload; k1 is used as AES key to decrypt response

#### V3 Protocol Details Confirmed
- Header: 83 70 | size(2B BE) | 0x20 | pad<<4|type
- Types: 0=handshake_req, 1=handshake_rsp, 3=enc_rsp, 6=enc_req, F=error
- Handshake: client sends token, device responds with 64B (32B AES-CBC enc + 32B SHA256)
- local_key = strxor(decrypt(k1, response_payload), k1)
- V2 packets inside V3 encrypted payload with hardcoded SIGN_KEY
- SIGN_KEY = "xhdiwjnchekd4d512chdjx5d8e4c394D2D7S" (hardcoded in msmart-ng)
- ENC_KEY = md5(SIGN_KEY) (hardcoded)

#### Error Response Observed
- Device responds with type=0xF ERROR packet when token is wrong
- Payload: 2B packet_id + "ERRO" (truncated "ERROR")
- msmart-ng authenticates successfully with the same token+k1

#### LAN Protocol Attack Surface
- Response IDs: PROPERTIES_ACK(0xB0), PROPERTIES(0xB1), CAPABILITIES(0xB5), STATE(0xC0), GROUP_DATA(0xC1)
- No obvious "read cloud key" command in the LAN protocol
- V2 SIGN_KEY and ENC_KEY are hardcoded -- anyone with msmart-ng source can forge V2 packets
- Fuzzing targets: V3 packet parser, V2 frame parser (inside encrypted payload)

### Vector 6: Cloud Key Log Interception -- ANALYSIS

#### What is msmart_cloud_key_log_upload?
- A function in msmart_cloud.c that uploads key material to the cloud
- Fires AFTER successful cloud handshake (telemetry/diagnostic)
- Strings: "upload key log failed" / "upload key log ok"

#### The Passthrough Relay Approach (Simplest Path)
1. DNAT :443 from device -> the emulator relay
2. Relay forwards hello to real cloud (module.appsmb.com)
3. Cloud responds with type-1 -> relay captures + forwards to device
4. Device accepts (real response, real key1 match)
5. Device uploads key log -> relay captures it!
6. We now have: hello + type-1 response + key log upload data

#### Replay Attack Potential
- Capture type-1 response during passthrough
- Replay it for subsequent hellos (offline mode)
- Works IF the hello nonce does not affect the response

### KEY DISCOVERY: k1 IS Already Known!

**The k1 field in HA config_entries IS the cloud key for LAN authentication.**
- Stored as CONF_KEY = "k1" in the midea_ac custom component
- Used in device.authenticate(token, key) where key = k1
- The V3 handshake uses it as the AES key to decrypt the device response

**This means: for LAN authentication, we already have everything.**
The remaining question is whether k1 (LAN auth key) is the SAME as
key1 (cloud phone-home secret in the license). They might be:
- The same value (cloud key1 = LAN auth key)
- Different values (separate keys for separate purposes)

**If they are the same: we can already build the cloud emulator!**
The SST server would answer the hello with type-1 = RSA_encrypt(key1 | session_key),
encrypted to the device's public key from the hello. We have key1 (from HA config)
and the device's public key (from the captured hello).

---

## Addendum: SST Cloud Replay — BREAKTHROUGH (2026-12-30)

### The Test

1. Set up passthrough relay on the emulator host:443 (DNS override: module.appsmb.com -> <SERVER_IP>)
2. Captured full cloud session: hello (type=0, 424B) + cloud response (type=1, 168B) + encrypted traffic
3. Stopped relay, started emulator in replay mode
4. Emulator replays the captured type-1 response for every hello
5. No upstream forwarding — pure local replay

### The Result

**The device ACCEPTS the replayed type-1 response.**

- Device sends hello -> emulator replays captured type-1 -> device sends type=2 (session confirmation)
- Device stays connected, reconnects cleanly every ~18-30 seconds (normal SST lifecycle)
- HA entity `climate.ar_escritorio` stays AVAILABLE the entire time
- No WiFi dropout, no DHCP renew, no reboot, no exclamation mark
- Temperature rising (25.5 -> 26.5) = AC running normally

### Key Finding: Replay is NONCE-INDEPENDENT

The cloud type-1 response does NOT incorporate the hello's random nonce (R1).
A single captured response works for ALL subsequent hellos from that device.

**We do NOT need key1 to answer the phone-home!**

### Comparison with Firewall Test

| Metric | Cloud blocked (firewall) | Cloud replayed (emulator) |
|--------|--------------------------|---------------------------|
| Session cycle | ~17s | ~18-30s |
| WiFi dropout | YES | NO |
| DHCP renew | YES | NO |
| HA entity | OFFLINE (exclamation) | AVAILABLE |
| Reboot | YES (counter > 10) | NO |
| TCP reconnect | With network reset | Clean only |

### Captured Session Data

- Hello: 424B total, type=0, packet_id=0, 416B payload
- Cloud response: 168B total, type=1, packet_id=0, 160B data (128B RSA + 32B SHA256)
- Type 2: 54B total, type=2, pad=0xb, 46B data (session confirmation)
- Subsequent: type=3 encrypted frames (102-230B)

### Remaining Work

1. Capture type-1 responses for ALL 10 devices (run relay for each)
2. Make emulator serve per-device responses (match by device identity in hello)
3. Remove DNS override dependency (use DNAT :443 instead, or keep DNS)
4. Package as systemd service
5. Test with cloud fully firewalled (no internet at all)
6. Handle the ~30s reconnect cycle (optional: send proper ACKs to keep session alive longer)

### Files

- `midea_test/relay_capture.py` — full frame capture relay (passthrough mode)
- `midea_test/sst_emulator.py` — replay emulator (pure replay mode)
- `midea_test/captures_relay1/<DEVICE_IP>/` — captured frames from passthrough
- `midea_test/captures_emu/<DEVICE_IP>/` — emulator session captures

---

## Addendum: Second Setup — In-Order Replay and :28443 Units (2026-12-30)

Tests on a different home, with two units: one with a USB dongle (`module.appsmb.com:443`)
and one with an integrated Wi-Fi board (`module-eu.msmartlife.net:28443`). The LAN side was
watched from the router (DHCP requests) and from HA (entity availability).

### Cloud Blocked, No Emulator

| Unit | How it was blocked | Wi-Fi rejoin | HA entity |
|------|--------------------|--------------|-----------|
| Integrated board (:28443) | DNS override to 127.0.0.1 | every 190 s | unavailable ~16 s on most rejoins |
| USB dongle (:443) | Firewall drop | every ~126 s | unavailable until unblocked (12 min) |

- Every rejoin was a new DHCP request.
- The DNS override alone had no effect on the USB dongle: it kept connecting to a cloud IP
  without a DNS lookup. It did look the name up after rejoining Wi-Fi. A port forward (DNAT)
  catches it either way.

### Repeated Type-3 Frames Are Rejected

Replaying the type-1 response works on both units, so it is nonce-independent on :28443 too.
Answering every type-3 frame with the same captured frame (`ack_template.bin`) does not:

| Unit | Session with a repeated frame | Result |
|------|-------------------------------|--------|
| Integrated board | closed by the unit after 16 s, every time | Wi-Fi rejoin after 190 s, as if blocked |
| USB dongle | type-15 frame, closed after 105 s | HA entity unavailable for 105 s |

So completing the login is not what keeps the unit on Wi-Fi: it also needs valid type-3
answers. Replaying the cloud's type-3 frames in their original order is accepted.

### In-Order Replay Results

Both units blocked from the internet, each with a ~12 min capture (30 cloud frames):

| | Integrated board (:28443) | USB dongle (:443) |
|---|---------------------------|-------------------|
| Session length | 12 min 17 s, the whole capture | 3 min, then 10+ min |
| End of capture | connection closed, new hello after 0.2 s | connection closed, new hello after 0.15 s |
| Wi-Fi rejoins | none (lease renewals only) | none (lease renewals only) |
| HA entity | available the whole time | available the whole time |

### Overnight Results, 7 Units

Six units with an integrated board and the USB dongle, all blocked from the internet, each
with a capture of about an hour (114-133 cloud frames), for 12 hours of replay:

| | Integrated boards (6 units) | USB dongle |
|---|-----------------------------|------------|
| Session length (median) | 13-26 min | 10 min |
| Wi-Fi rejoins | none | 1 |
| HA entity unavailable | never | once, for 16 s |

- The dongle's single dropout is not new: it had about 3 of them per day, mostly ~16 s long,
  while it was still connected to the real cloud.
- Units usually hang up before the capture runs out, then log in again at once and stay
  available. So a capture of an hour does not give longer sessions than one of 12 minutes.
  The likely cause is status messages the unit sends at other moments than during the
  capture, which shifts the answers after them.
- One unit sent three such messages right after the login while it was being captured. In
  replay it hung up and logged in again every minute, without dropping off Wi-Fi. Capturing
  it again fixed that.
