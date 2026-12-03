# VerifyTpmClear

**English** | [繁體中文](README_zhTW.md)

Read-only TPM 2.0 post-clear state verification utility for UEFI Shell and firmware validation labs.

**Source version:** `1.0.2-basic` · **Report schema:** `1` · **Profile:** `BASIC_OWNER_STATE`

VerifyTpmClear 是一套在作業系統啟動前執行的 TPM 2.0 狀態檢查工具，適合 BIOS/UEFI 驗證、TPM Clear 測試及 LAB 報告留存。工具只查詢 TPM 狀態，不會執行 TPM Clear。

> [!IMPORTANT]
> `BASIC PASS` means that the observed TPM state satisfies this tool's basic owner-state checks. It is not proof that a TPM Clear event occurred, that previous keys are unusable, or that physical storage has been sanitized.

## Features

- Pre-OS verification via `EFI_TCG2_PROTOCOL`, without Windows or Linux TPM drivers.
- Read-only TPM commands: `TPM2_GetCapability`, `TPM2_ReadPublic`, and `TPM2_NV_ReadPublic`.
- Persistent object and NV index enumeration with mandatory count cross-checks.
- Owner/platform classification; platform-owned objects and platform-created NV indices are reported but are not automatic failures.
- Independent conventional SRK handle check and inventory consistency check.
- Explicit PASS/FAIL/ERROR evidence, bounded response parsing and retries.
- Plain-text reports with SUT ID, run ID, RTC validity, schema version, and verification completeness.
- Report export through a temporary file; existing reports are protected from replacement by default.

## Requirements

- TPM 2.0 enabled and exposed through the firmware's TCG2 protocol.
- UEFI Shell and an EFI executable matching the system's firmware architecture.
- Writable EFI-accessible filesystem, typically a FAT32 USB drive.
- Firmware policy must permit execution of the EFI binary (including any applicable Secure Boot signature requirements).

## Quick start

1. Download [`VerifyTpmPcr.efi`](VerifyTpmPcr.efi?raw=true) or build it from source.
2. Copy the EFI application to a writable USB drive.
3. Boot into UEFI Shell, refresh filesystem mappings, and select the USB drive. `fs0:` is an example; the actual mapping may differ.

```text
map -r
fs0:
VerifyTpmPcr.efi --help
VerifyTpmPcr.efi --sut-id SUT01 --run-id POST_CLEAR --output after.txt
```

The repository and tool purpose are named **VerifyTpmClear**, while the checked-in executable and EDK II module are named `VerifyTpmPcr`. The built-in help currently uses `VerifyTpmClear.efi`; use the actual filename on your drive. Despite the legacy `Pcr` name, this version does not read or validate PCR values.

## Command-line options

| Option | Description |
| --- | --- |
| `--help`, `-h`, `/?` | Display usage and exit. |
| `--output <file.txt>` | Set the report filename. Default: `tpm_clear_report.txt`. |
| `<file.txt>` | Positional alternative to `--output`; do not combine both. |
| `--sut-id <id>` | Identify the system under test. Default: `UNSPECIFIED`. |
| `--run-id <id>` | Identify a test run. Defaults to RTC-derived timestamp or `NO_RTC`. |
| `--overwrite` | Allow replacement of an existing report. |

Report filenames must use `[A-Za-z0-9_-]+.txt` (case-insensitive extension, 64 characters maximum including extension). IDs use `[A-Za-z0-9_-]+` and have a maximum length of 48 characters. Directory paths are not accepted as output filenames.

## Verification criteria

All seven evidence checks are required for `BASIC PASS`.

| Check | Expected state / evaluation |
| --- | --- |
| TPM presence and family | TCG2 protocol available, TPM present, family 2.0. |
| Hierarchy visibility | Storage and endorsement hierarchies enabled (`shEnable`, `ehEnable`). |
| Authorization flags | Owner, endorsement and lockout auth-set bits are clear. `DisableClear` is informational. |
| Dictionary attack status | Lockout counter is zero and TPM is not in lockout. |
| Persistent objects | No owner-range persistent handles (`0x81000000`–`0x817FFFFF`); enumeration count matches `TPM_PT_HR_PERSISTENT`. |
| NV indices | No non-platform-created NV indices; `TPMA_NV_PLATFORMCREATE` classifies entries; count matches `TPM_PT_HR_NV_INDEX`. |
| Conventional SRK | Handle `0x81000001` is absent; `ReadPublic` and inventory agree when inventory is valid. |

TPM manufacturer and firmware version are collected when available. A query failure or incomplete mandatory check is not treated as evidence that an object is absent.

## Suggested LAB validation procedure

1. Capture a baseline report before the approved TPM Clear procedure.
2. Perform TPM Clear through the platform's authorized firmware or management workflow. This utility does not issue the clear command. Back up any required TPM-protected data and ensure recovery credentials are available before clearing.
3. Reboot into UEFI Shell **before booting an OS** that may automatically provision the TPM.
4. Capture a separate post-clear report and verify its result, completeness, and export status.
5. Retain both reports with the SUT identity and the independent record of the clear operation.

Example commands for the two separate runs:

```text
VerifyTpmPcr.efi --sut-id SUT01 --run-id BEFORE --output before.txt
VerifyTpmPcr.efi --sut-id SUT01 --run-id AFTER --output after.txt
```

The reports are independent snapshots; the program does not automatically compare them or prove a change of storage seed. A previously unprovisioned TPM can already satisfy the basic checks before a clear.

## Report output

Reports are stored under `\TPMReports\` at the root of the volume from which the EFI application was loaded, not necessarily the Shell's current filesystem or directory.

```text
TPMReports/
  before.txt
  after.txt
```

Illustrative successful report summary (not a captured hardware result):

```text
VERIFICATION_PROFILE   : BASIC_OWNER_STATE
CLEAR_EVENT_PROVEN     : NO
STORAGE_SEED_CHANGE    : NOT_VERIFIED
OLD_KEY_USABILITY      : NOT_VERIFIED
PHYSICAL_SANITIZATION  : NOT_VERIFIED

VERIFICATION_RESULT   : BASIC PASS
VERIFICATION_COMPLETE : YES
FAILED_CHECKS         : 0
ERROR_CHECKS          : 0
```

| Verification result | Meaning | EFI return status (before export adjustment) |
| --- | --- | --- |
| `BASIC PASS` | All required checks completed without violations or errors. | `EFI_SUCCESS` |
| `FAIL` | At least one violation was detected, even if other checks were incomplete. | `EFI_ABORTED` |
| `ERROR` | No confirmed violation, but one or more required checks were incomplete or errored. | `EFI_DEVICE_ERROR` |

Individual evidence states can also be `PASS`, `FAIL`, `FAIL (INCOMPLETE)`, `ERROR`, or `NOT_RUN`.

The console prints `REPORT_EXPORT`, `RUN_RESULT`, `EXIT_STATUS`, and `REPORT_PATH` after verification. For a successful documented run, require `VERIFICATION_RESULT: BASIC PASS`, `VERIFICATION_COMPLETE: YES`, `REPORT_EXPORT: PASS`, and `RUN_RESULT: PASS`. An export failure can turn an otherwise successful verification into an execution error. Invalid arguments and allocation failures can exit before a report is generated.

## Build from source (EDK II)

The repository contains an EDK II application (`UEFI_APPLICATION`) and its platform description. The DSC declares `X64`, `IA32`, and `AARCH64` architectures and `DEBUG`, `RELEASE`, and `NOOPT` targets. Architecture declarations do not establish hardware compatibility or successful builds on each architecture.

Use an initialized [EDK II](https://github.com/tianocore/edk2) workspace with BaseTools, MdePkg and a matching compiler/toolchain. Place the three source/build files in the workspace or integrate them as a package. The checked-in DSC uses `VerifyTpmPcr.inf` as its component path, so if cloning into a workspace subdirectory, update that component entry to the workspace-relative INF path (for example `VerifyTpmClear/VerifyTpmPcr.inf`) in your local build copy.

Example for an initialized Linux EDK II workspace with a configured `GCC5` toolchain and the repository in `VerifyTpmClear/`:

```bash
build -p VerifyTpmClear/VerifyTpmPcr.dsc -a X64 -b RELEASE -t GCC5
```

Use the toolchain tag supported by your EDK II installation (for example a configured Visual Studio toolchain on Windows). The declared output directory is `Build/VerifyTpmPcr`; locate `VerifyTpmPcr.efi` in the selected target/toolchain and architecture build outputs. These build instructions are illustrative and have not been independently compiled as part of this documentation update.

## Repository layout

```text
VerifyTpmClear/
  VerifyTpmPcr.c     # UEFI entry point, TPM queries, checks and report export
  VerifyTpmPcr.inf   # EDK II application module definition
  VerifyTpmPcr.dsc   # EDK II platform/build configuration
  VerifyTpmPcr.efi   # Checked-in EFI executable
  README.md         # English documentation
  README_zhTW.md    # Traditional Chinese documentation
```

## Scope and limitations

- This is a basic owner-state verification tool, not a TPM Clear implementation, PCR integrity verifier, remote attestation service, or certified sanitization tool.
- It does not verify hierarchy authorization policies, storage seed changes, historical clear events, old key usability, platform content, or physical sanitization.
- Platform-created NV entries and platform-range persistent objects may legitimately remain; their contents are not verified.
- Firmware or OS provisioning may create new objects after clearing, causing a later snapshot to fail this profile.
- Report files are plain text, not signed or independently attested. Treat them as LAB evidence rather than cryptographic proof.
- The checked-in binary's architecture, signature, reproducibility, and correspondence to the current source have not been independently verified by this documentation update.
- No license file is currently provided; do not assume redistribution rights beyond those granted by the repository owner.

## References

- [Trusted Computing Group — TPM Library Specification](https://trustedcomputinggroup.org/resource/tpm-library-specification/)
- [UEFI Specifications](https://uefi.org/specifications)
- [TianoCore EDK II](https://github.com/tianocore/edk2)
