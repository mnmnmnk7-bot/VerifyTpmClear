# VerifyTpmClear

[English](README.md) | **繁體中文**

適用於 UEFI Shell 與韌體驗證實驗室（LAB）的唯讀 TPM 2.0 Clear 後狀態驗證工具。

**原始碼版本：** `1.0.2-basic` · **報告格式版本：** `1` · **驗證設定檔：** `BASIC_OWNER_STATE`

VerifyTpmClear 在作業系統啟動前執行 TPM 2.0 狀態檢查，適合 BIOS／UEFI 驗證、TPM Clear 測試及 LAB 報告留存。工具只查詢 TPM 狀態，不會執行 TPM Clear。

> [!IMPORTANT]
> `BASIC PASS` 僅表示當下可觀測的 TPM 狀態符合本工具的基本 Owner 狀態驗證條件，不能證明 TPM Clear 事件確實發生、舊金鑰已無法使用，或實體儲存空間已完成資料清除。

## 功能特色

- 透過 `EFI_TCG2_PROTOCOL` 在 OS 啟動前進行驗證，不依賴 Windows 或 Linux TPM 驅動程式。
- 僅使用唯讀 TPM 指令：`TPM2_GetCapability`、`TPM2_ReadPublic`、`TPM2_NV_ReadPublic`。
- 列舉持久性物件（Persistent Objects）及 NV 索引，並強制交叉比對數量。
- 區分 Owner 與 Platform 類別；Platform 持久性物件及 Platform 建立的 NV 索引會列入報告，但不直接判定為失敗。
- 獨立檢查慣用 SRK Handle，並與列舉結果進行一致性比對。
- 明確區分 PASS／FAIL／ERROR，限制回應解析範圍及重試次數。
- 輸出純文字報告，包含 SUT ID、Run ID、RTC 有效性、報告格式版本及驗證完整性。
- 透過暫存檔匯出報告，預設禁止覆寫既有報告。

## 執行環境需求

- 已啟用 TPM 2.0，且韌體提供 TCG2 Protocol。
- UEFI Shell，以及符合系統韌體架構的 EFI 執行檔。
- UEFI 可存取且可寫入的檔案系統，例如 FAT32 USB 隨身碟。
- 韌體安全政策允許執行該 EFI 執行檔（包含適用的 Secure Boot 簽章要求）。

## 快速開始

1. 下載 [`VerifyTpmPcr.efi`](VerifyTpmPcr.efi?raw=true)，或自行從原始碼編譯。
2. 將 EFI 執行檔複製至可寫入的 USB 隨身碟。
3. 進入 UEFI Shell，重新整理檔案系統映射，並切換至 USB 隨身碟。以下以 `fs0:` 為例，實際映射可能不同。

```text
map -r
fs0:
VerifyTpmPcr.efi --help
VerifyTpmPcr.efi --sut-id SUT01 --run-id POST_CLEAR --output after.txt
```

專案名稱為 **VerifyTpmClear**，但目前 Repository 內的 EFI 執行檔及 EDK II 模組名稱仍為 `VerifyTpmPcr`。內建說明使用 `VerifyTpmClear.efi`，實際執行時請以儲存裝置上的檔名為準。雖然沿用舊有的 Pcr 命名，本版本並不讀取或驗證 PCR 數值。

## 命令列參數

| 參數 | 說明 |
| --- | --- |
| `--help`、`-h`、`/?` | 顯示使用說明後結束。 |
| `--output <file.txt>` | 指定報告檔名，預設為 `tpm_clear_report.txt`。 |
| `<file.txt>` | 直接指定報告檔名，不可與 `--output` 同時使用。 |
| `--sut-id <id>` | 指定受測系統識別碼，預設為 `UNSPECIFIED`。 |
| `--run-id <id>` | 指定測試執行識別碼；預設使用 RTC 產生的時間戳記，RTC 無效時使用 `NO_RTC`。 |
| `--overwrite` | 允許覆寫既有報告。 |

報告檔名須符合 `[A-Za-z0-9_-]+.txt`，副檔名不區分大小寫，包含副檔名最多 64 個字元。ID 須符合 `[A-Za-z0-9_-]+`，最多 48 個字元。報告檔名不可包含目錄路徑。

## 驗證項目與判定條件

以下七項必要驗證均須通過，才能判定為 `BASIC PASS`。

| 驗證項目 | 預期狀態／判定條件 |
| --- | --- |
| TPM 存在性與版本 | TCG2 Protocol 可用、TPM 存在，且 Family 為 2.0。 |
| Hierarchy 可見性 | Storage 與 Endorsement Hierarchy 均啟用（`shEnable`、`ehEnable`）。 |
| Authorization Flags | Owner、Endorsement、Lockout 的 auth-set 旗標均未設定；`DisableClear` 僅供參考。 |
| Dictionary Attack 狀態 | Lockout Counter 為 0，且 TPM 未處於 Lockout 狀態。 |
| Persistent Objects | 不存在 Owner 範圍內的持久性 Handle（`0x81000000`–`0x817FFFFF`），且列舉數量與 `TPM_PT_HR_PERSISTENT` 一致。 |
| NV Indices | 不存在非 Platform 建立的 NV 索引；以 `TPMA_NV_PLATFORMCREATE` 旗標分類，且列舉數量與 `TPM_PT_HR_NV_INDEX` 一致。 |
| 慣用 SRK Handle | Handle `0x81000001` 不存在；列舉有效時，`ReadPublic` 與列舉結果須一致。 |

工具亦會在可取得時記錄 TPM 製造商及韌體版本。查詢失敗或必要驗證未完成，不得視為物件不存在的證據。

## 建議 LAB 驗證流程

1. 在執行經授權的 TPM Clear 程序前，先擷取基準報告（Baseline）。
2. 透過平台允許的韌體或管理流程執行 TPM Clear。本工具不會發送 Clear 指令。清除前應備份必要的 TPM 保護資料，並確認復原憑證（例如 BitLocker 復原金鑰）可用。
3. 重新開機進入 UEFI Shell，**不要先啟動可能自動佈建 TPM 的作業系統**。
4. 擷取獨立的 Clear 後報告，確認驗證結果、完整性與匯出狀態。
5. 保存兩份報告、SUT 識別資訊及獨立的 Clear 操作紀錄。

Clear 前、後分別執行下列指令：

```text
VerifyTpmPcr.efi --sut-id SUT01 --run-id BEFORE --output before.txt
VerifyTpmPcr.efi --sut-id SUT01 --run-id AFTER --output after.txt
```

兩份報告為獨立的狀態快照。程式不會自動比較報告，也無法證明 Storage Seed 已變更。尚未佈建的 TPM 可能在 Clear 前就已符合基本驗證條件。

## 報告輸出

報告儲存在 EFI 執行檔載入來源磁碟區根目錄下的 `\\TPMReports\\`，不一定是 UEFI Shell 目前所在的磁碟區或目錄。

```text
TPMReports/
  before.txt
  after.txt
```

成功報告摘要範例（僅示意，非實機測試結果）：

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

| 驗證結果 | 說明 | EFI 回傳狀態（尚未考慮匯出結果） |
| --- | --- | --- |
| `BASIC PASS` | 所有必要驗證均已完成，未發現違反條件或錯誤。 | `EFI_SUCCESS` |
| `FAIL` | 至少發現一項不符合驗證條件，即使其他驗證尚未完成。 | `EFI_ABORTED` |
| `ERROR` | 未確認有違反條件，但至少一項必要驗證未完成或發生錯誤。 | `EFI_DEVICE_ERROR` |

各個驗證項目的狀態可能為 `PASS`、`FAIL`、`FAIL (INCOMPLETE)`、`ERROR` 或 `NOT_RUN`。

驗證結束後，主控台會顯示 `REPORT_EXPORT`、`RUN_RESULT`、`EXIT_STATUS` 與 `REPORT_PATH`。完整成功且已留存報告的測試須同時符合：

- `VERIFICATION_RESULT: BASIC PASS`
- `VERIFICATION_COMPLETE: YES`
- `REPORT_EXPORT: PASS`
- `RUN_RESULT: PASS`

即使 TPM 驗證通過，報告匯出失敗仍可能使整體執行結果變成 ERROR。參數無效或記憶體配置失敗時，程式可能在產生報告前就結束。

## 從原始碼編譯（EDK II）

Repository 包含 EDK II 應用程式（`UEFI_APPLICATION`）及平台描述檔。DSC 宣告支援 `X64`、`IA32`、`AARCH64` 架構，以及 `DEBUG`、`RELEASE`、`NOOPT` 建置目標。這些宣告不代表各架構已完成編譯或實機相容性驗證。

請使用已初始化的 [EDK II](https://github.com/tianocore/edk2) Workspace，並準備 BaseTools、MdePkg 與對應的編譯工具鏈。將 C、INF、DSC 三個檔案放入 Workspace，或整合為套件。目前 DSC 的 Components 路徑為 `VerifyTpmPcr.inf`；若將 Repository 複製至 Workspace 子目錄，請在本地編譯用的 DSC 修改該路徑，例如 `VerifyTpmClear/VerifyTpmPcr.inf`。

以下範例假設 Linux EDK II Workspace 已初始化、已設定 `GCC5` 工具鏈，且 Repository 位於 `VerifyTpmClear/`：

```bash
build -p VerifyTpmClear/VerifyTpmPcr.dsc -a X64 -b RELEASE -t GCC5
```

請依 EDK II 安裝環境選擇對應的工具鏈標籤，例如 Windows 下已設定的 Visual Studio 工具鏈。DSC 指定的輸出目錄為 `Build/VerifyTpmPcr`，請在對應建置目標、工具鏈及架構的輸出目錄尋找 `VerifyTpmPcr.efi`。

上述編譯指令為操作範例，本次文件更新未實際執行編譯驗證。

## Repository 目錄結構

```text
VerifyTpmClear/
  VerifyTpmPcr.c     # UEFI 進入點、TPM 查詢、驗證與報告匯出
  VerifyTpmPcr.inf   # EDK II 應用程式模組定義
  VerifyTpmPcr.dsc   # EDK II 平台及編譯設定
  VerifyTpmPcr.efi   # Repository 內附的 EFI 執行檔
  README.md         # 英文文件
  README_zhTW.md    # 繁體中文文件
```

## 驗證範圍與限制

- 本工具僅提供基本 Owner 狀態驗證，不是 TPM Clear 執行工具、PCR 完整性驗證工具、遠端證明（Remote Attestation）服務或經認證的資料清除工具。
- 不驗證 Hierarchy Authorization Policy、Storage Seed 是否變更、歷史 Clear 事件、舊金鑰是否仍可使用、Platform 內容或實體資料清除結果。
- Platform 建立的 NV 索引及 Platform 範圍的持久性物件可能合法保留；本工具不驗證其內容。
- 韌體或 OS 可能在 Clear 後重新佈建 TPM，導致後續狀態快照不符合本驗證設定檔。
- 報告為純文字，未經數位簽章或獨立證明，應作為 LAB 測試紀錄，而非密碼學證據。
- Repository 內附 EFI 執行檔的架構、簽章、可重現建置性，以及與目前原始碼的一致性，未於本次文件更新中獨立驗證。
- 目前 Repository 未提供授權檔案，請勿自行假設擁有超出 Repository 擁有者授予範圍的再散布權利。

## 參考資料

- [Trusted Computing Group — TPM Library Specification](https://trustedcomputinggroup.org/resource/tpm-library-specification/)
- [UEFI Specifications](https://uefi.org/specifications)
- [TianoCore EDK II](https://github.com/tianocore/edk2)
