#include <Uefi.h>
#include <Guid/FileInfo.h>
#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/PrintLib.h>
#include <Library/UefiLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiRuntimeServicesTableLib.h>
#include <Protocol/Tcg2Protocol.h>
#include <Protocol/LoadedImage.h>
#include <Protocol/SimpleFileSystem.h>
#include <Protocol/Shell.h>
#include <Protocol/ShellParameters.h>
#include <IndustryStandard/Tpm20.h>

#define TOOL_VERSION                  "1.0.2-basic"
#define REPORT_SCHEMA_VERSION         "1"
#define REPORT_DIR_NAME               L"TPMReports"
#define DEFAULT_REPORT_FILENAME       L"tpm_clear_report.txt"
#define TPM_FAMILY_20                 0x322E3000  // "2.0\0"
#define TPM_SRK_HANDLE                0x81000001
#define TPM_PERSISTENT_OWNER_MAX      0x817FFFFF
#define TPM_RC_READPUBLIC_HANDLE_1    0x0000018B
#define TPM_RC_UNAVAILABLE            MAX_UINT32
#define TPM_MAX_RESP_SIZE             4096
#define TPM_MAX_HANDLES_TRACKED       256
#define TPM_MAX_CAP_PAGES             32
#define TPM_MAX_RETRIES               5
#define REPORT_BUFFER_SIZE            (64 * 1024)
#define MAX_REPORT_FILENAME_LEN       64
#define MAX_ID_STR_LEN                48

#define TPM_AUTH_SET_MASK             (BIT0 | BIT1 | BIT2)
#define TPMA_NV_PLATFORMCREATE_BIT    BIT30

typedef struct {
  BOOLEAN  Required;
  BOOLEAN  Executed;
  BOOLEAN  HasViolation;
  BOOLEAN  HasError;
} VERIFY_CHECK_EVIDENCE;

typedef struct {
  VERIFY_CHECK_EVIDENCE  Presence;
  VERIFY_CHECK_EVIDENCE  Visibility;
  VERIFY_CHECK_EVIDENCE  Auth;
  VERIFY_CHECK_EVIDENCE  DictionaryAttack;
  VERIFY_CHECK_EVIDENCE  PersistentObjects;
  VERIFY_CHECK_EVIDENCE  NvIndices;
  VERIFY_CHECK_EVIDENCE  SrkCheck;
} TPM_VERIFY_EVIDENCE_SET;

typedef struct {
  EFI_TCG2_PROTOCOL  *Protocol;
  UINT32             MaxCommandSize;
  UINT32             MaxResponseSize;
} TPM_TRANSPORT_CTX;

typedef struct {
  EFI_STATUS  OperationStatus;
  EFI_STATUS  TransportStatus;
  EFI_STATUS  ParseStatus;
  BOOLEAN     ParseAttempted;
  BOOLEAN     TpmRcValid;
  BOOLEAN     RetryExhausted;
  UINT32      TpmRc;
  UINT32      ResponseSize;
  UINT32      Attempts;
} TPM_COMMAND_RESULT;

typedef struct {
  CONST UINT8  *Ptr;
  UINT32       Remaining;
} TPM_CURSOR;

typedef struct {
  CHAR8    *Buf;
  UINTN    Capacity;
  UINTN    Offset;
  BOOLEAN  Truncated;
} REPORT_CTX;

typedef struct {
  CHAR16   *OutputFileName;
  CHAR16   *SutId;
  CHAR16   *RunId;
  BOOLEAN  AllowOverwrite;
  BOOLEAN  ShowHelp;
} CLI_OPTIONS;

#pragma pack(push, 1)
typedef struct {
  TPM2_COMMAND_HEADER  Header;
  UINT32               Capability;
  UINT32               Property;
  UINT32               PropertyCount;
} TPM2_GET_CAPABILITY_CMD;

typedef struct {
  TPM2_COMMAND_HEADER  Header;
  UINT32               ObjectHandle;
} TPM2_READ_PUBLIC_CMD;

typedef struct {
  TPM2_COMMAND_HEADER  Header;
  UINT32               NvIndex;
} TPM2_NV_READ_PUBLIC_CMD;
#pragma pack(pop)

STATIC_ASSERT (sizeof (TPM2_COMMAND_HEADER) == 10, "TPM2_COMMAND_HEADER must be 10 bytes");
STATIC_ASSERT (sizeof (TPM2_GET_CAPABILITY_CMD) == 22, "TPM2_GET_CAPABILITY_CMD must be 22 bytes");
STATIC_ASSERT (sizeof (TPM2_READ_PUBLIC_CMD) == 14, "TPM2_READ_PUBLIC_CMD must be 14 bytes");
STATIC_ASSERT (sizeof (TPM2_NV_READ_PUBLIC_CMD) == 14, "TPM2_NV_READ_PUBLIC_CMD must be 14 bytes");

// -----------------------------------------------------------------------------
// Validation & CLI Helpers
// -----------------------------------------------------------------------------

STATIC
BOOLEAN
IsSafeAsciiTokenChar (
  IN CHAR16  Ch
  )
{
  return ((Ch >= L'A' && Ch <= L'Z') ||
          (Ch >= L'a' && Ch <= L'z') ||
          (Ch >= L'0' && Ch <= L'9') ||
          Ch == L'_' || Ch == L'-');
}

STATIC
BOOLEAN
IsValidSafeId (
  IN CONST CHAR16  *IdStr
  )
{
  UINTN  Len;
  UINTN  Idx;

  if (IdStr == NULL) {
    return FALSE;
  }
  Len = StrLen (IdStr);
  if (Len == 0 || Len > MAX_ID_STR_LEN) {
    return FALSE;
  }
  for (Idx = 0; Idx < Len; Idx++) {
    if (!IsSafeAsciiTokenChar (IdStr[Idx])) {
      return FALSE;
    }
  }
  return TRUE;
}

STATIC
BOOLEAN
IsValidReportFileName (
  IN CONST CHAR16  *Name
  )
{
  UINTN  Len;
  UINTN  Idx;

  if (Name == NULL) {
    return FALSE;
  }
  Len = StrLen (Name);
  if (Len < 5 || Len > MAX_REPORT_FILENAME_LEN) {
    return FALSE;
  }

  for (Idx = 0; Idx < (Len - 4); Idx++) {
    if (!IsSafeAsciiTokenChar (Name[Idx])) {
      return FALSE;
    }
  }

  if (Name[Len - 4] != L'.' ||
      (Name[Len - 3] != L't' && Name[Len - 3] != L'T') ||
      (Name[Len - 2] != L'x' && Name[Len - 2] != L'X') ||
      (Name[Len - 1] != L't' && Name[Len - 1] != L'T'))
  {
    return FALSE;
  }
  return TRUE;
}

STATIC
EFI_STATUS
ParseCommandLine (
  IN  EFI_HANDLE   ImageHandle,
  OUT CLI_OPTIONS  *Opts
  )
{
  EFI_STATUS                     Status;
  EFI_SHELL_PARAMETERS_PROTOCOL  *ShellParams;
  UINTN                          Idx;
  BOOLEAN                        SeenOutput    = FALSE;
  BOOLEAN                        SeenOverwrite = FALSE;
  BOOLEAN                        SeenSutId     = FALSE;
  BOOLEAN                        SeenRunId     = FALSE;

  ZeroMem (Opts, sizeof (*Opts));

  Status = gBS->HandleProtocol (
                  ImageHandle,
                  &gEfiShellParametersProtocolGuid,
                  (VOID **)&ShellParams
                  );
  if (EFI_ERROR (Status) || ShellParams == NULL || ShellParams->Argc <= 1) {
    return EFI_SUCCESS;
  }

  for (Idx = 1; Idx < ShellParams->Argc; Idx++) {
    CHAR16  *Arg = ShellParams->Argv[Idx];
    if (Arg == NULL || Arg[0] == L'\0') {
      return EFI_INVALID_PARAMETER;
    }

    if (StrCmp (Arg, L"-h") == 0 || StrCmp (Arg, L"--help") == 0 || StrCmp (Arg, L"/?") == 0) {
      Opts->ShowHelp = TRUE;
      return EFI_SUCCESS;
    } else if (StrCmp (Arg, L"--overwrite") == 0) {
      if (SeenOverwrite) {
        Print (L"ERROR: Duplicate --overwrite option.\n");
        return EFI_INVALID_PARAMETER;
      }
      SeenOverwrite        = TRUE;
      Opts->AllowOverwrite = TRUE;
    } else if (StrCmp (Arg, L"--output") == 0) {
      if (SeenOutput || (Idx + 1) >= ShellParams->Argc) {
        Print (L"ERROR: Invalid or duplicate --output option.\n");
        return EFI_INVALID_PARAMETER;
      }
      Idx++;
      if (!IsValidReportFileName (ShellParams->Argv[Idx])) {
        Print (L"ERROR: Invalid filename (allowed: [A-Za-z0-9_-]+.txt).\n");
        return EFI_INVALID_PARAMETER;
      }
      SeenOutput           = TRUE;
      Opts->OutputFileName = ShellParams->Argv[Idx];
    } else if (StrCmp (Arg, L"--sut-id") == 0) {
      if (SeenSutId || (Idx + 1) >= ShellParams->Argc) {
        Print (L"ERROR: Invalid or duplicate --sut-id option.\n");
        return EFI_INVALID_PARAMETER;
      }
      Idx++;
      if (!IsValidSafeId (ShellParams->Argv[Idx])) {
        Print (L"ERROR: Invalid --sut-id (allowed: [A-Za-z0-9_-]+).\n");
        return EFI_INVALID_PARAMETER;
      }
      SeenSutId   = TRUE;
      Opts->SutId = ShellParams->Argv[Idx];
    } else if (StrCmp (Arg, L"--run-id") == 0) {
      if (SeenRunId || (Idx + 1) >= ShellParams->Argc) {
        Print (L"ERROR: Invalid or duplicate --run-id option.\n");
        return EFI_INVALID_PARAMETER;
      }
      Idx++;
      if (!IsValidSafeId (ShellParams->Argv[Idx])) {
        Print (L"ERROR: Invalid --run-id (allowed: [A-Za-z0-9_-]+).\n");
        return EFI_INVALID_PARAMETER;
      }
      SeenRunId   = TRUE;
      Opts->RunId = ShellParams->Argv[Idx];
    } else if (Arg[0] != L'-') {
      // Positional output filename (e.g., VerifyTpmClear.efi before.txt)
      if (SeenOutput) {
        Print (L"ERROR: Duplicate output filename: %s\n", Arg);
        return EFI_INVALID_PARAMETER;
      }
      if (!IsValidReportFileName (Arg)) {
        Print (L"ERROR: Invalid filename (allowed: [A-Za-z0-9_-]+.txt).\n");
        return EFI_INVALID_PARAMETER;
      }
      SeenOutput           = TRUE;
      Opts->OutputFileName = Arg;
    } else {
      Print (L"ERROR: Unknown argument: %s\n", Arg);
      return EFI_INVALID_PARAMETER;
    }
  }

  return EFI_SUCCESS;
}

// -----------------------------------------------------------------------------
// Report & Formatting Helpers
// -----------------------------------------------------------------------------

STATIC
CONST CHAR8 *
EvidenceStateToStr (
  IN CONST VERIFY_CHECK_EVIDENCE  *Ev
  )
{
  if (!Ev->Executed) {
    return "NOT_RUN";
  }
  if (Ev->HasViolation && Ev->HasError) {
    return "FAIL (INCOMPLETE)";
  }
  if (Ev->HasViolation) {
    return "FAIL";
  }
  if (Ev->HasError) {
    return "ERROR";
  }
  return "PASS";
}

STATIC
VOID
ReportAppend (
  IN OUT REPORT_CTX   *Ctx,
  IN     CONST CHAR8  *Text
  )
{
  UINTN  Len;
  UINTN  Avail;

  if (Text == NULL) {
    return;
  }

  Print (L"%a", Text);

  if (Ctx == NULL || Ctx->Buf == NULL) {
    return;
  }

  Len = AsciiStrLen (Text);
  if (Len == 0) {
    return;
  }

  if (Ctx->Capacity == 0 || Ctx->Offset >= Ctx->Capacity - 1) {
    Ctx->Truncated = TRUE;
    return;
  }

  Avail = (Ctx->Capacity - 1) - Ctx->Offset;
  if (Len > Avail) {
    CopyMem (Ctx->Buf + Ctx->Offset, Text, Avail);
    Ctx->Offset += Avail;
    Ctx->Buf[Ctx->Offset] = '\0';
    Ctx->Truncated = TRUE;
  } else {
    CopyMem (Ctx->Buf + Ctx->Offset, Text, Len);
    Ctx->Offset += Len;
    Ctx->Buf[Ctx->Offset] = '\0';
  }
}

STATIC
EFI_STATUS
FormatHexString (
  IN  CONST UINT8  *Data,
  IN  UINTN        DataSize,
  OUT CHAR8        *OutStr,
  IN  UINTN        OutStrSize
  )
{
  UINTN  Idx;
  UINTN  Pos = 0;

  if (OutStr == NULL || OutStrSize == 0 || (Data == NULL && DataSize != 0)) {
    return EFI_INVALID_PARAMETER;
  }
  OutStr[0] = '\0';

  if (DataSize > ((OutStrSize - 1) / 2)) {
    return EFI_BUFFER_TOO_SMALL;
  }

  for (Idx = 0; Idx < DataSize; Idx++) {
    Pos += AsciiSPrint (OutStr + Pos, OutStrSize - Pos, "%02X", Data[Idx]);
  }
  return EFI_SUCCESS;
}

STATIC
VOID
FormatCmdResultStr (
  IN  CONST TPM_COMMAND_RESULT  *CmdRes,
  OUT CHAR8                     *OutStr,
  IN  UINTN                     OutStrSize
  )
{
  CONST CHAR8  *ParseStr;

  ParseStr = CmdRes->ParseAttempted ? "ATTEMPTED" : "NOT_RUN";
  if (CmdRes->TpmRcValid) {
    AsciiSPrint (
      OutStr,
      OutStrSize,
      "Op=%r, Transport=%r, Parse=%a(%r), TPM_RC=0x%08X, Attempts=%u%a",
      CmdRes->OperationStatus,
      CmdRes->TransportStatus,
      ParseStr,
      CmdRes->ParseStatus,
      CmdRes->TpmRc,
      CmdRes->Attempts,
      CmdRes->RetryExhausted ? " [RETRY_EXHAUSTED]" : ""
      );
  } else {
    AsciiSPrint (
      OutStr,
      OutStrSize,
      "Op=%r, Transport=%r, Parse=%a(%r), TPM_RC=UNAVAILABLE, Attempts=%u",
      CmdRes->OperationStatus,
      CmdRes->TransportStatus,
      ParseStr,
      CmdRes->ParseStatus,
      CmdRes->Attempts
      );
  }
}

// -----------------------------------------------------------------------------
// Safe Cursor Parser & Name Validator
// -----------------------------------------------------------------------------

STATIC
EFI_STATUS
CursorReadU8 (
  IN OUT TPM_CURSOR  *Cur,
  OUT    UINT8       *Val
  )
{
  if (Cur->Remaining < 1) {
    return EFI_COMPROMISED_DATA;
  }
  *Val = *Cur->Ptr;
  Cur->Ptr += 1;
  Cur->Remaining -= 1;
  return EFI_SUCCESS;
}

STATIC
EFI_STATUS
CursorReadU16Be (
  IN OUT TPM_CURSOR  *Cur,
  OUT    UINT16      *Val
  )
{
  if (Cur->Remaining < 2) {
    return EFI_COMPROMISED_DATA;
  }
  *Val = SwapBytes16 (ReadUnaligned16 ((CONST UINT16 *)Cur->Ptr));
  Cur->Ptr += 2;
  Cur->Remaining -= 2;
  return EFI_SUCCESS;
}

STATIC
EFI_STATUS
CursorReadU32Be (
  IN OUT TPM_CURSOR  *Cur,
  OUT    UINT32      *Val
  )
{
  if (Cur->Remaining < 4) {
    return EFI_COMPROMISED_DATA;
  }
  *Val = SwapBytes32 (ReadUnaligned32 ((CONST UINT32 *)Cur->Ptr));
  Cur->Ptr += 4;
  Cur->Remaining -= 4;
  return EFI_SUCCESS;
}

STATIC
EFI_STATUS
CursorReadBytes (
  IN OUT TPM_CURSOR    *Cur,
  IN     UINT32        Len,
  OUT    CONST UINT8   **OutPtr
  )
{
  if (Len > Cur->Remaining) {
    return EFI_COMPROMISED_DATA;
  }
  if (OutPtr != NULL) {
    *OutPtr = Cur->Ptr;
  }
  Cur->Ptr += Len;
  Cur->Remaining -= Len;
  return EFI_SUCCESS;
}

STATIC
UINT16
GetHashDigestSize (
  IN UINT16  HashAlg
  )
{
  switch (HashAlg) {
    case TPM_ALG_SHA1:    return 20;
    case TPM_ALG_SHA256:  return 32;
    case TPM_ALG_SHA384:  return 48;
    case TPM_ALG_SHA512:  return 64;
    case TPM_ALG_SM3_256: return 32;
    default:              return 0;
  }
}

STATIC
BOOLEAN
ValidateDigestName (
  IN UINT16       ExpectedNameAlg,
  IN CONST UINT8  *NameBuf,
  IN UINT16       NameSize
  )
{
  UINT16  DigestSize;
  UINT16  EmbeddedAlg;

  DigestSize = GetHashDigestSize (ExpectedNameAlg);
  if (DigestSize == 0 || NameSize != (UINT16)(2 + DigestSize)) {
    return FALSE;
  }

  EmbeddedAlg = SwapBytes16 (ReadUnaligned16 ((CONST UINT16 *)NameBuf));
  return (EmbeddedAlg == ExpectedNameAlg);
}

STATIC
EFI_STATUS
ValidateTpmResponse (
  IN  CONST UINT8  *Buffer,
  IN  UINT32       BufferSize,
  OUT UINT32       *ResponseSize,
  OUT UINT32       *ResponseCode
  )
{
  UINT16  Tag;
  UINT32  Size;
  UINT32  Code;

  if (Buffer == NULL || ResponseSize == NULL || ResponseCode == NULL) {
    return EFI_INVALID_PARAMETER;
  }
  if (BufferSize < 10) {
    return EFI_BAD_BUFFER_SIZE;
  }

  Tag  = SwapBytes16 (ReadUnaligned16 ((CONST UINT16 *)Buffer));
  Size = SwapBytes32 (ReadUnaligned32 ((CONST UINT32 *)(Buffer + 2)));
  Code = SwapBytes32 (ReadUnaligned32 ((CONST UINT32 *)(Buffer + 6)));

  if (Size < 10 || Size > BufferSize) {
    return EFI_COMPROMISED_DATA;
  }
  if (Tag != TPM_ST_NO_SESSIONS) {
    return EFI_COMPROMISED_DATA;
  }
  if (Code != TPM_RC_SUCCESS && Size != 10) {
    return EFI_COMPROMISED_DATA;
  }

  *ResponseSize = Size;
  *ResponseCode = Code;
  return EFI_SUCCESS;
}

// -----------------------------------------------------------------------------
// Transport with MaxCommand/MaxResponse Clamping & RC Tracking
// -----------------------------------------------------------------------------

STATIC
BOOLEAN
IsRetryableTpmRc (
  IN UINT32  Rc
  )
{
  return (Rc == TPM_RC_RETRY || Rc == TPM_RC_TESTING || Rc == TPM_RC_YIELDED);
}

STATIC
BOOLEAN
IsReadPublicHandleError (
  IN UINT32  Rc
  )
{
  return (Rc == TPM_RC_READPUBLIC_HANDLE_1);
}

STATIC
EFI_STATUS
Tpm2SubmitWithRetry (
  IN  CONST TPM_TRANSPORT_CTX  *TpmCtx,
  IN  CONST UINT8              *CmdBuf,
  IN  UINT32                   CmdSize,
  OUT UINT8                    *RespBuf,
  IN  UINT32                   RespBufSize,
  OUT TPM_COMMAND_RESULT       *CmdRes
  )
{
  UINT32  Attempt;
  UINT32  EffectiveRespSize;
  UINT32  RespSize;
  UINT32  TpmRc;

  if (CmdRes == NULL) {
    return EFI_INVALID_PARAMETER;
  }

  ZeroMem (CmdRes, sizeof (*CmdRes));
  CmdRes->OperationStatus = EFI_NOT_READY;
  CmdRes->TransportStatus = EFI_NOT_READY;
  CmdRes->ParseStatus     = EFI_NOT_READY;
  CmdRes->TpmRc           = TPM_RC_UNAVAILABLE;

  if (TpmCtx == NULL || TpmCtx->Protocol == NULL || CmdBuf == NULL || RespBuf == NULL) {
    CmdRes->OperationStatus = EFI_INVALID_PARAMETER;
    return EFI_INVALID_PARAMETER;
  }

  EffectiveRespSize = (TpmCtx->MaxResponseSize > 0) ? MIN (RespBufSize, TpmCtx->MaxResponseSize) : RespBufSize;
  if (CmdSize < sizeof (TPM2_COMMAND_HEADER) ||
      (TpmCtx->MaxCommandSize > 0 && CmdSize > TpmCtx->MaxCommandSize) ||
      EffectiveRespSize < sizeof (TPM2_RESPONSE_HEADER))
  {
    CmdRes->OperationStatus = EFI_BAD_BUFFER_SIZE;
    return EFI_BAD_BUFFER_SIZE;
  }

  for (Attempt = 1; Attempt <= TPM_MAX_RETRIES; Attempt++) {
    CmdRes->Attempts        = Attempt;
    CmdRes->ParseAttempted  = FALSE;
    CmdRes->ParseStatus     = EFI_NOT_READY;
    CmdRes->TpmRcValid      = FALSE;
    CmdRes->TpmRc           = TPM_RC_UNAVAILABLE;
    CmdRes->ResponseSize    = 0;

    ZeroMem (RespBuf, EffectiveRespSize);
    CmdRes->TransportStatus = TpmCtx->Protocol->SubmitCommand (
                                                  TpmCtx->Protocol,
                                                  CmdSize,
                                                  (UINT8 *)CmdBuf,
                                                  EffectiveRespSize,
                                                  RespBuf
                                                  );
    if (EFI_ERROR (CmdRes->TransportStatus)) {
      CmdRes->OperationStatus = CmdRes->TransportStatus;
      return CmdRes->OperationStatus;
    }

    CmdRes->ParseAttempted = TRUE;
    CmdRes->ParseStatus    = ValidateTpmResponse (RespBuf, EffectiveRespSize, &RespSize, &TpmRc);
    if (EFI_ERROR (CmdRes->ParseStatus)) {
      CmdRes->OperationStatus = CmdRes->ParseStatus;
      return CmdRes->OperationStatus;
    }

    CmdRes->ResponseSize = RespSize;
    CmdRes->TpmRc        = TpmRc;
    CmdRes->TpmRcValid   = TRUE;

    if (!IsRetryableTpmRc (TpmRc)) {
      CmdRes->OperationStatus = EFI_SUCCESS;
      return EFI_SUCCESS;
    }

    if (Attempt < TPM_MAX_RETRIES) {
      gBS->Stall (50000);
    }
  }

  CmdRes->RetryExhausted  = TRUE;
  CmdRes->OperationStatus = EFI_TIMEOUT;
  return EFI_TIMEOUT;
}

// -----------------------------------------------------------------------------
// TPM 2.0 Commands
// -----------------------------------------------------------------------------

STATIC
EFI_STATUS
Tpm2GetProperty (
  IN  CONST TPM_TRANSPORT_CTX  *TpmCtx,
  IN  UINT32                   PropertyId,
  OUT UINT32                   *PropertyValue,
  OUT TPM_COMMAND_RESULT       *CmdRes
  )
{
  EFI_STATUS               Status;
  TPM2_GET_CAPABILITY_CMD  Cmd;
  UINT8                    RespBuf[256];
  TPM_CURSOR               Cur;
  UINT8                    MoreData;
  UINT32                   Cap;
  UINT32                   Count;
  UINT32                   RetProp;
  UINT32                   RetVal;

  ZeroMem (&Cmd, sizeof (Cmd));
  Cmd.Header.tag         = SwapBytes16 (TPM_ST_NO_SESSIONS);
  Cmd.Header.paramSize   = SwapBytes32 (sizeof (Cmd));
  Cmd.Header.commandCode = SwapBytes32 (TPM_CC_GetCapability);
  Cmd.Capability         = SwapBytes32 (TPM_CAP_TPM_PROPERTIES);
  Cmd.Property           = SwapBytes32 (PropertyId);
  Cmd.PropertyCount      = SwapBytes32 (1);

  Status = Tpm2SubmitWithRetry (TpmCtx, (CONST UINT8 *)&Cmd, sizeof (Cmd), RespBuf, sizeof (RespBuf), CmdRes);
  if (EFI_ERROR (Status)) {
    return Status;
  }
  if (CmdRes->TpmRc != TPM_RC_SUCCESS) {
    CmdRes->OperationStatus = EFI_DEVICE_ERROR;
    return EFI_DEVICE_ERROR;
  }

  Cur.Ptr       = RespBuf + 10;
  Cur.Remaining = CmdRes->ResponseSize - 10;

  if (EFI_ERROR (CursorReadU8 (&Cur, &MoreData)) ||
      EFI_ERROR (CursorReadU32Be (&Cur, &Cap)) ||
      EFI_ERROR (CursorReadU32Be (&Cur, &Count)))
  {
    CmdRes->ParseStatus     = EFI_COMPROMISED_DATA;
    CmdRes->OperationStatus = EFI_COMPROMISED_DATA;
    return EFI_COMPROMISED_DATA;
  }

  if ((MoreData != 0 && MoreData != 1) || Cap != TPM_CAP_TPM_PROPERTIES) {
    CmdRes->ParseStatus     = EFI_COMPROMISED_DATA;
    CmdRes->OperationStatus = EFI_COMPROMISED_DATA;
    return EFI_COMPROMISED_DATA;
  }

  if (Count == 0) {
    Status                  = (Cur.Remaining == 0 && MoreData == 0) ? EFI_NOT_FOUND : EFI_COMPROMISED_DATA;
    CmdRes->ParseStatus     = (Status == EFI_NOT_FOUND) ? EFI_SUCCESS : EFI_COMPROMISED_DATA;
    CmdRes->OperationStatus = Status;
    return Status;
  }

  if (Count != 1 || Cur.Remaining != 8) {
    CmdRes->ParseStatus     = EFI_COMPROMISED_DATA;
    CmdRes->OperationStatus = EFI_COMPROMISED_DATA;
    return EFI_COMPROMISED_DATA;
  }

  if (EFI_ERROR (CursorReadU32Be (&Cur, &RetProp)) ||
      EFI_ERROR (CursorReadU32Be (&Cur, &RetVal)) ||
      Cur.Remaining != 0)
  {
    CmdRes->ParseStatus     = EFI_COMPROMISED_DATA;
    CmdRes->OperationStatus = EFI_COMPROMISED_DATA;
    return EFI_COMPROMISED_DATA;
  }

  if (RetProp != PropertyId) {
    CmdRes->OperationStatus = EFI_NOT_FOUND;
    return EFI_NOT_FOUND;
  }

  *PropertyValue          = RetVal;
  CmdRes->OperationStatus = EFI_SUCCESS;
  return EFI_SUCCESS;
}

STATIC
EFI_STATUS
Tpm2EnumerateHandles (
  IN  CONST TPM_TRANSPORT_CTX  *TpmCtx,
  IN  UINT32                   HandleTypePrefix,
  OUT UINT32                   *HandlesOut,
  IN  UINT32                   MaxHandles,
  OUT UINT32                   *TotalCount,
  OUT TPM_COMMAND_RESULT       *CmdRes
  )
{
  EFI_STATUS               Status;
  TPM2_GET_CAPABILITY_CMD  Cmd;
  UINT8                    RespBuf[TPM_MAX_RESP_SIZE];
  TPM_CURSOR               Cur;
  UINT32                   NextProp;
  UINT32                   Page;
  UINT8                    MoreData;
  UINT32                   Cap;
  UINT32                   Count;
  UINT32                   Idx;
  UINT32                   LastHandle;

  *TotalCount = 0;
  NextProp    = HandleTypePrefix;
  LastHandle  = 0;

  for (Page = 0; Page < TPM_MAX_CAP_PAGES; Page++) {
    ZeroMem (&Cmd, sizeof (Cmd));
    Cmd.Header.tag         = SwapBytes16 (TPM_ST_NO_SESSIONS);
    Cmd.Header.paramSize   = SwapBytes32 (sizeof (Cmd));
    Cmd.Header.commandCode = SwapBytes32 (TPM_CC_GetCapability);
    Cmd.Capability         = SwapBytes32 (TPM_CAP_HANDLES);
    Cmd.Property           = SwapBytes32 (NextProp);
    Cmd.PropertyCount      = SwapBytes32 (64);

    Status = Tpm2SubmitWithRetry (TpmCtx, (CONST UINT8 *)&Cmd, sizeof (Cmd), RespBuf, sizeof (RespBuf), CmdRes);
    if (EFI_ERROR (Status)) {
      return Status;
    }
    if (CmdRes->TpmRc != TPM_RC_SUCCESS) {
      CmdRes->OperationStatus = EFI_DEVICE_ERROR;
      return EFI_DEVICE_ERROR;
    }

    Cur.Ptr       = RespBuf + 10;
    Cur.Remaining = CmdRes->ResponseSize - 10;

    if (EFI_ERROR (CursorReadU8 (&Cur, &MoreData)) ||
        EFI_ERROR (CursorReadU32Be (&Cur, &Cap)) ||
        EFI_ERROR (CursorReadU32Be (&Cur, &Count)))
    {
      CmdRes->ParseStatus     = EFI_COMPROMISED_DATA;
      CmdRes->OperationStatus = EFI_COMPROMISED_DATA;
      return EFI_COMPROMISED_DATA;
    }

    if ((MoreData != 0 && MoreData != 1) || Cap != TPM_CAP_HANDLES || Count > 64) {
      CmdRes->ParseStatus     = EFI_COMPROMISED_DATA;
      CmdRes->OperationStatus = EFI_COMPROMISED_DATA;
      return EFI_COMPROMISED_DATA;
    }
    if (Count > (Cur.Remaining / 4) || Cur.Remaining != (Count * 4)) {
      CmdRes->ParseStatus     = EFI_COMPROMISED_DATA;
      CmdRes->OperationStatus = EFI_COMPROMISED_DATA;
      return EFI_COMPROMISED_DATA;
    }

    if (Count == 0) {
      if (MoreData != 0) {
        CmdRes->ParseStatus     = EFI_COMPROMISED_DATA;
        CmdRes->OperationStatus = EFI_COMPROMISED_DATA;
        return EFI_COMPROMISED_DATA;
      }
      return EFI_SUCCESS;
    }

    for (Idx = 0; Idx < Count; Idx++) {
      UINT32  Handle;

      Status = CursorReadU32Be (&Cur, &Handle);
      if (EFI_ERROR (Status)) {
        CmdRes->ParseStatus     = Status;
        CmdRes->OperationStatus = Status;
        return Status;
      }

      if ((Handle & 0xFF000000) != HandleTypePrefix) {
        CmdRes->ParseStatus     = EFI_COMPROMISED_DATA;
        CmdRes->OperationStatus = EFI_COMPROMISED_DATA;
        return EFI_COMPROMISED_DATA;
      }
      if (*TotalCount > 0 && Handle <= LastHandle) {
        CmdRes->ParseStatus     = EFI_COMPROMISED_DATA;
        CmdRes->OperationStatus = EFI_COMPROMISED_DATA;
        return EFI_COMPROMISED_DATA;
      }
      if (*TotalCount >= MaxHandles) {
        CmdRes->OperationStatus = EFI_BUFFER_TOO_SMALL;
        return EFI_BUFFER_TOO_SMALL;
      }

      HandlesOut[*TotalCount] = Handle;
      (*TotalCount)++;
      LastHandle = Handle;
    }

    if (MoreData == 0) {
      return EFI_SUCCESS;
    }

    if (LastHandle == 0xFFFFFFFF || ((LastHandle + 1) & 0xFF000000) != HandleTypePrefix) {
      CmdRes->ParseStatus     = EFI_COMPROMISED_DATA;
      CmdRes->OperationStatus = EFI_COMPROMISED_DATA;
      return EFI_COMPROMISED_DATA;
    }
    NextProp = LastHandle + 1;
  }

  CmdRes->OperationStatus = EFI_BUFFER_TOO_SMALL;
  return EFI_BUFFER_TOO_SMALL;
}

STATIC
EFI_STATUS
Tpm2NvReadPublicInfo (
  IN  CONST TPM_TRANSPORT_CTX  *TpmCtx,
  IN  UINT32                   NvIndex,
  OUT UINT32                   *Attributes,
  OUT UINT16                   *DataSize,
  OUT TPM_COMMAND_RESULT       *CmdRes
  )
{
  EFI_STATUS               Status;
  TPM2_NV_READ_PUBLIC_CMD  Cmd;
  UINT8                    RespBuf[1024];
  TPM_CURSOR               Cur;
  TPM_CURSOR               PubCur;
  UINT16                   NvPubSize;
  CONST UINT8              *NvPubPtr;
  UINT16                   NvNameSize;
  CONST UINT8              *NvNamePtr;
  UINT32                   RetIndex;
  UINT16                   NameAlg;
  UINT16                   AuthPolicySize;
  UINT16                   DigestSize;

  ZeroMem (&Cmd, sizeof (Cmd));
  Cmd.Header.tag         = SwapBytes16 (TPM_ST_NO_SESSIONS);
  Cmd.Header.paramSize   = SwapBytes32 (sizeof (Cmd));
  Cmd.Header.commandCode = SwapBytes32 (TPM_CC_NV_ReadPublic);
  Cmd.NvIndex            = SwapBytes32 (NvIndex);

  Status = Tpm2SubmitWithRetry (TpmCtx, (CONST UINT8 *)&Cmd, sizeof (Cmd), RespBuf, sizeof (RespBuf), CmdRes);
  if (EFI_ERROR (Status)) {
    return Status;
  }
  if (CmdRes->TpmRc != TPM_RC_SUCCESS) {
    CmdRes->OperationStatus = EFI_DEVICE_ERROR;
    return EFI_DEVICE_ERROR;
  }

  Cur.Ptr       = RespBuf + 10;
  Cur.Remaining = CmdRes->ResponseSize - 10;

  if (EFI_ERROR (CursorReadU16Be (&Cur, &NvPubSize)) ||
      NvPubSize == 0 ||
      EFI_ERROR (CursorReadBytes (&Cur, NvPubSize, &NvPubPtr)))
  {
    CmdRes->ParseStatus     = EFI_COMPROMISED_DATA;
    CmdRes->OperationStatus = EFI_COMPROMISED_DATA;
    return EFI_COMPROMISED_DATA;
  }

  if (EFI_ERROR (CursorReadU16Be (&Cur, &NvNameSize)) ||
      EFI_ERROR (CursorReadBytes (&Cur, NvNameSize, &NvNamePtr)) ||
      Cur.Remaining != 0)
  {
    CmdRes->ParseStatus     = EFI_COMPROMISED_DATA;
    CmdRes->OperationStatus = EFI_COMPROMISED_DATA;
    return EFI_COMPROMISED_DATA;
  }

  PubCur.Ptr       = NvPubPtr;
  PubCur.Remaining = NvPubSize;

  if (EFI_ERROR (CursorReadU32Be (&PubCur, &RetIndex)) ||
      EFI_ERROR (CursorReadU16Be (&PubCur, &NameAlg)) ||
      EFI_ERROR (CursorReadU32Be (&PubCur, Attributes)) ||
      EFI_ERROR (CursorReadU16Be (&PubCur, &AuthPolicySize)) ||
      EFI_ERROR (CursorReadBytes (&PubCur, AuthPolicySize, NULL)) ||
      EFI_ERROR (CursorReadU16Be (&PubCur, DataSize)) ||
      PubCur.Remaining != 0)
  {
    CmdRes->ParseStatus     = EFI_COMPROMISED_DATA;
    CmdRes->OperationStatus = EFI_COMPROMISED_DATA;
    return EFI_COMPROMISED_DATA;
  }

  DigestSize = GetHashDigestSize (NameAlg);
  if (RetIndex != NvIndex ||
      DigestSize == 0 ||
      (AuthPolicySize != 0 && AuthPolicySize != DigestSize) ||
      !ValidateDigestName (NameAlg, NvNamePtr, NvNameSize))
  {
    CmdRes->ParseStatus     = EFI_COMPROMISED_DATA;
    CmdRes->OperationStatus = EFI_COMPROMISED_DATA;
    return EFI_COMPROMISED_DATA;
  }

  return EFI_SUCCESS;
}

STATIC
EFI_STATUS
ReadPersistentObjectName (
  IN  CONST TPM_TRANSPORT_CTX  *TpmCtx,
  IN  UINT32                   Handle,
  OUT BOOLEAN                  *Exists,
  OUT BOOLEAN                  *MetadataValid,
  OUT UINT16                   *NameAlgOut,
  OUT UINT8                    *NameBuf,
  IN  UINT16                   NameBufMax,
  OUT UINT16                   *NameSizeOut,
  OUT TPM_COMMAND_RESULT       *CmdRes
  )
{
  EFI_STATUS            Status;
  TPM2_READ_PUBLIC_CMD  Cmd;
  UINT8                 RespBuf[TPM_MAX_RESP_SIZE];
  TPM_CURSOR            Cur;
  TPM_CURSOR            PubCur;
  UINT16                OutPubSize;
  CONST UINT8           *OutPubPtr;
  UINT16                ObjType;
  UINT16                NameAlg;
  UINT16                NameSize;
  CONST UINT8           *NamePtr;
  UINT16                QualNameSize;

  *Exists        = FALSE;
  *MetadataValid = FALSE;
  *NameAlgOut    = 0;
  *NameSizeOut   = 0;

  ZeroMem (&Cmd, sizeof (Cmd));
  Cmd.Header.tag         = SwapBytes16 (TPM_ST_NO_SESSIONS);
  Cmd.Header.paramSize   = SwapBytes32 (sizeof (Cmd));
  Cmd.Header.commandCode = SwapBytes32 (TPM_CC_ReadPublic);
  Cmd.ObjectHandle       = SwapBytes32 (Handle);

  Status = Tpm2SubmitWithRetry (TpmCtx, (CONST UINT8 *)&Cmd, sizeof (Cmd), RespBuf, sizeof (RespBuf), CmdRes);
  if (EFI_ERROR (Status)) {
    return Status;
  }

  if (CmdRes->TpmRc != TPM_RC_SUCCESS) {
    if (IsReadPublicHandleError (CmdRes->TpmRc)) {
      *Exists        = FALSE;
      *MetadataValid = TRUE;
      return EFI_SUCCESS;
    }
    CmdRes->OperationStatus = EFI_DEVICE_ERROR;
    return EFI_DEVICE_ERROR;
  }

  *Exists       = TRUE;
  Cur.Ptr       = RespBuf + 10;
  Cur.Remaining = CmdRes->ResponseSize - 10;

  if (EFI_ERROR (CursorReadU16Be (&Cur, &OutPubSize)) ||
      OutPubSize < 10 ||
      EFI_ERROR (CursorReadBytes (&Cur, OutPubSize, &OutPubPtr)) ||
      EFI_ERROR (CursorReadU16Be (&Cur, &NameSize)) ||
      EFI_ERROR (CursorReadBytes (&Cur, NameSize, &NamePtr)) ||
      EFI_ERROR (CursorReadU16Be (&Cur, &QualNameSize)) ||
      QualNameSize == 0 ||
      EFI_ERROR (CursorReadBytes (&Cur, QualNameSize, NULL)) ||
      Cur.Remaining != 0)
  {
    CmdRes->ParseStatus     = EFI_COMPROMISED_DATA;
    CmdRes->OperationStatus = EFI_COMPROMISED_DATA;
    return EFI_COMPROMISED_DATA;
  }

  PubCur.Ptr       = OutPubPtr;
  PubCur.Remaining = OutPubSize;
  if (EFI_ERROR (CursorReadU16Be (&PubCur, &ObjType)) ||
      EFI_ERROR (CursorReadU16Be (&PubCur, &NameAlg)) ||
      !ValidateDigestName (NameAlg, NamePtr, NameSize))
  {
    CmdRes->ParseStatus     = EFI_COMPROMISED_DATA;
    CmdRes->OperationStatus = EFI_COMPROMISED_DATA;
    return EFI_COMPROMISED_DATA;
  }

  if (NameSize > NameBufMax) {
    CmdRes->OperationStatus = EFI_BUFFER_TOO_SMALL;
    return EFI_BUFFER_TOO_SMALL;
  }

  CopyMem (NameBuf, NamePtr, NameSize);
  *NameAlgOut    = NameAlg;
  *NameSizeOut   = NameSize;
  *MetadataValid = TRUE;
  return EFI_SUCCESS;
}

// -----------------------------------------------------------------------------
// Safe Report Publication via TPMReports\ + .tmp -> SetInfo Rename
// -----------------------------------------------------------------------------

STATIC
EFI_STATUS
GetFileInfoAlloc (
  IN  EFI_FILE_PROTOCOL  *File,
  OUT EFI_FILE_INFO      **FileInfoOut
  )
{
  EFI_STATUS     Status;
  UINTN          InfoSize = 0;
  EFI_FILE_INFO  *Info    = NULL;

  *FileInfoOut = NULL;
  Status = File->GetInfo (File, &gEfiFileInfoGuid, &InfoSize, NULL);
  if (Status != EFI_BUFFER_TOO_SMALL || InfoSize == 0 || InfoSize > 4096) {
    return EFI_ERROR (Status) ? Status : EFI_DEVICE_ERROR;
  }

  Info = AllocateZeroPool (InfoSize);
  if (Info == NULL) {
    return EFI_OUT_OF_RESOURCES;
  }

  Status = File->GetInfo (File, &gEfiFileInfoGuid, &InfoSize, Info);
  if (EFI_ERROR (Status)) {
    FreePool (Info);
    return Status;
  }

  *FileInfoOut = Info;
  return EFI_SUCCESS;
}

STATIC
EFI_STATUS
RenameFileViaSetInfo (
  IN EFI_FILE_PROTOCOL  *File,
  IN CONST CHAR16       *NewFileName
  )
{
  EFI_STATUS     Status;
  EFI_FILE_INFO  *OldInfo = NULL;
  EFI_FILE_INFO  *NewInfo = NULL;
  UINTN          NewInfoSize;

  Status = GetFileInfoAlloc (File, &OldInfo);
  if (EFI_ERROR (Status)) {
    return Status;
  }

  NewInfoSize = SIZE_OF_EFI_FILE_INFO + StrSize (NewFileName);
  NewInfo     = AllocateZeroPool (NewInfoSize);
  if (NewInfo == NULL) {
    FreePool (OldInfo);
    return EFI_OUT_OF_RESOURCES;
  }

  CopyMem (NewInfo, OldInfo, SIZE_OF_EFI_FILE_INFO);
  NewInfo->Size = NewInfoSize;
  StrCpyS (NewInfo->FileName, StrLen (NewFileName) + 1, NewFileName);

  Status = File->SetInfo (File, &gEfiFileInfoGuid, NewInfoSize, NewInfo);

  FreePool (NewInfo);
  FreePool (OldInfo);
  return Status;
}

STATIC
EFI_STATUS
PublishReportFileSafe (
  IN  EFI_HANDLE    ImageHandle,
  IN  CONST CHAR16  *FinalFileName,
  IN  CONST CHAR16  *TempFileName,
  IN  BOOLEAN       AllowOverwrite,
  IN  CONST VOID    *Buffer,
  IN  UINTN         BufferSize
  )
{
  EFI_STATUS                       Status;
  EFI_STATUS                       CloseStatus;
  EFI_LOADED_IMAGE_PROTOCOL        *LoadedImage;
  EFI_SIMPLE_FILE_SYSTEM_PROTOCOL  *SimpleFs;
  EFI_FILE_PROTOCOL                *RootDir   = NULL;
  EFI_FILE_PROTOCOL                *ReportDir = NULL;
  EFI_FILE_PROTOCOL                *File      = NULL;
  EFI_FILE_INFO                    *Info      = NULL;
  UINTN                            WriteSize;

  if (!IsValidReportFileName (FinalFileName)) {
    return EFI_INVALID_PARAMETER;
  }

  Status = gBS->HandleProtocol (ImageHandle, &gEfiLoadedImageProtocolGuid, (VOID **)&LoadedImage);
  if (EFI_ERROR (Status)) {
    return Status;
  }
  Status = gBS->HandleProtocol (LoadedImage->DeviceHandle, &gEfiSimpleFileSystemProtocolGuid, (VOID **)&SimpleFs);
  if (EFI_ERROR (Status)) {
    return Status;
  }
  Status = SimpleFs->OpenVolume (SimpleFs, &RootDir);
  if (EFI_ERROR (Status) || RootDir == NULL) {
    return EFI_ERROR (Status) ? Status : EFI_DEVICE_ERROR;
  }

  Status = RootDir->Open (
                      RootDir,
                      &ReportDir,
                      REPORT_DIR_NAME,
                      EFI_FILE_MODE_READ | EFI_FILE_MODE_WRITE | EFI_FILE_MODE_CREATE,
                      EFI_FILE_DIRECTORY
                      );
  if (EFI_ERROR (Status) || ReportDir == NULL) {
    RootDir->Close (RootDir);
    return EFI_ERROR (Status) ? Status : EFI_DEVICE_ERROR;
  }

  Status = ReportDir->Open (ReportDir, &File, (CHAR16 *)FinalFileName, EFI_FILE_MODE_READ, 0);
  if (Status == EFI_SUCCESS) {
    Status = GetFileInfoAlloc (File, &Info);
    File->Close (File);
    File = NULL;
    if (EFI_ERROR (Status)) {
      ReportDir->Close (ReportDir);
      RootDir->Close (RootDir);
      return Status;
    }
    if ((Info->Attribute & EFI_FILE_DIRECTORY) != 0) {
      FreePool (Info);
      ReportDir->Close (ReportDir);
      RootDir->Close (RootDir);
      return EFI_ACCESS_DENIED;
    }
    FreePool (Info);
    if (!AllowOverwrite) {
      ReportDir->Close (ReportDir);
      RootDir->Close (RootDir);
      return EFI_ACCESS_DENIED;
    }
  } else if (Status != EFI_NOT_FOUND) {
    ReportDir->Close (ReportDir);
    RootDir->Close (RootDir);
    return Status;
  }

  Status = ReportDir->Open (
                        ReportDir,
                        &File,
                        (CHAR16 *)TempFileName,
                        EFI_FILE_MODE_READ | EFI_FILE_MODE_WRITE | EFI_FILE_MODE_CREATE,
                        0
                        );
  if (EFI_ERROR (Status)) {
    ReportDir->Close (ReportDir);
    RootDir->Close (RootDir);
    return Status;
  }

  WriteSize = BufferSize;
  Status = File->Write (File, &WriteSize, (VOID *)Buffer);
  if (Status != EFI_SUCCESS || WriteSize != BufferSize) {
    Status = EFI_ERROR (Status) ? Status : EFI_DEVICE_ERROR;
  }
  if (Status == EFI_SUCCESS) {
    Status = File->Flush (File);
  }
  if (Status != EFI_SUCCESS) {
    if (File->Delete (File) != EFI_SUCCESS) {
      Print (L"[EXPORT] WARNING: Failed to delete temp file %s\n", TempFileName);
    }
    ReportDir->Close (ReportDir);
    RootDir->Close (RootDir);
    return Status;
  }

  if (AllowOverwrite) {
    EFI_FILE_PROTOCOL  *OldFile = NULL;
    EFI_STATUS         OldSt;

    OldSt = ReportDir->Open (ReportDir, &OldFile, (CHAR16 *)FinalFileName, EFI_FILE_MODE_READ | EFI_FILE_MODE_WRITE, 0);
    if (OldSt == EFI_SUCCESS) {
      if (OldFile->Delete (OldFile) != EFI_SUCCESS) {
        File->Close (File);
        ReportDir->Close (ReportDir);
        RootDir->Close (RootDir);
        return EFI_DEVICE_ERROR;
      }
    } else if (OldSt != EFI_NOT_FOUND) {
      File->Close (File);
      ReportDir->Close (ReportDir);
      RootDir->Close (RootDir);
      return OldSt;
    }
  }

  Status = RenameFileViaSetInfo (File, FinalFileName);
  if (Status == EFI_SUCCESS) {
    Status = File->Flush (File);
  }

  CloseStatus = File->Close (File);
  if (Status == EFI_SUCCESS && CloseStatus != EFI_SUCCESS) {
    Status = CloseStatus;
  }
  CloseStatus = ReportDir->Close (ReportDir);
  if (Status == EFI_SUCCESS && CloseStatus != EFI_SUCCESS) {
    Status = CloseStatus;
  }
  CloseStatus = RootDir->Close (RootDir);
  if (Status == EFI_SUCCESS && CloseStatus != EFI_SUCCESS) {
    Status = CloseStatus;
  }

  return Status;
}

// -----------------------------------------------------------------------------
// Main Entry Point
// -----------------------------------------------------------------------------

EFI_STATUS
EFIAPI
UefiMain (
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE  *SystemTable
  )
{
  EFI_STATUS                        Status;
  EFI_STATUS                        ExportStatus;
  EFI_STATUS                        FinalStatus;
  EFI_TCG2_PROTOCOL                 *Tcg2Protocol;
  EFI_TCG2_BOOT_SERVICE_CAPABILITY  TcgCap;
  TPM_TRANSPORT_CTX                 TpmCtx;
  EFI_TIME                          Now;
  CLI_OPTIONS                       Opts;
  REPORT_CTX                        Report;
  TPM_VERIFY_EVIDENCE_SET           Ev;
  TPM_COMMAND_RESULT                CmdRes;

  CHAR8                             Line[512];
  CHAR8                             ErrStr[160];
  CHAR8                             RunId[64];
  CHAR8                             SutId[64];
  CHAR8                             TimeStr[32];
  BOOLEAN                           RtcValid = FALSE;
  CHAR16                            TempFileName[80];
  CHAR16                            *TargetFileName;

  UINT32   TpmFamily        = 0;
  UINT32   TpmVendor        = 0;
  UINT32   TpmFwVer1        = 0;
  UINT32   TpmFwVer2        = 0;
  UINT32   StartupClear     = 0;
  UINT32   PermanentFlags   = 0;
  UINT32   LockoutCounter   = 0;
  UINT32   ExpectedPersCnt  = 0;
  UINT32   ExpectedNvCnt    = 0;
  BOOLEAN  HavePersCnt      = FALSE;
  BOOLEAN  HaveNvCnt        = FALSE;
  UINT32   *Handles         = NULL;
  UINT32   HandleCount      = 0;
  UINT32   OwnerObjCount    = 0;
  UINT32   PlatObjCount     = 0;
  UINT32   OwnerNvCount     = 0;
  UINT32   PlatNvCount      = 0;
  UINT32   NvErrCount       = 0;
  UINT32   Idx;
  BOOLEAN  SrkInInventory   = FALSE;
  BOOLEAN  SrkExists        = FALSE;
  BOOLEAN  SrkMetaValid     = FALSE;
  UINT16   SrkNameAlg       = 0;
  UINT8    SrkName[128];
  UINT16   SrkNameSize      = 0;
  CHAR8    HexStr[260];

  UINT32   FailedChecks     = 0;
  UINT32   ErrorChecks      = 0;
  BOOLEAN  Complete         = FALSE;

  (VOID)SystemTable;

  Status = ParseCommandLine (ImageHandle, &Opts);
  if (EFI_ERROR (Status)) {
    Print (L"Usage: VerifyTpmClear.efi [output_file.txt] [--output <file.txt>] [--sut-id <id>] [--run-id <id>] [--overwrite] [--help]\n");
    return Status;
  }
  if (Opts.ShowHelp) {
    Print (L"Usage: VerifyTpmClear.efi [output_file.txt] [--output <file.txt>] [--sut-id <id>] [--run-id <id>] [--overwrite] [--help]\n");
    Print (L"  Reports are published under %s\\ on the EFI application's volume.\n", REPORT_DIR_NAME);
    Print (L"  Default filename: %s (overwrite disabled by default; add --overwrite to replace).\n", DEFAULT_REPORT_FILENAME);
    Print (L"  Allowed filename format: [A-Za-z0-9_-]+.txt\n");
    return EFI_SUCCESS;
  }

  if (gRT != NULL && !EFI_ERROR (gRT->GetTime (&Now, NULL)) && Now.Year >= 2020) {
    RtcValid = TRUE;
    AsciiSPrint (
      TimeStr,
      sizeof (TimeStr),
      "%04u-%02u-%02uT%02u:%02u:%02u",
      Now.Year,
      Now.Month,
      Now.Day,
      Now.Hour,
      Now.Minute,
      Now.Second
      );
  } else {
    AsciiSPrint (TimeStr, sizeof (TimeStr), "UNAVAILABLE");
  }

  if (Opts.SutId != NULL) {
    AsciiSPrint (SutId, sizeof (SutId), "%s", Opts.SutId);
  } else {
    AsciiSPrint (SutId, sizeof (SutId), "UNSPECIFIED");
  }

  if (Opts.RunId != NULL) {
    AsciiSPrint (RunId, sizeof (RunId), "%s", Opts.RunId);
  } else if (RtcValid) {
    AsciiSPrint (
      RunId,
      sizeof (RunId),
      "%04u%02u%02u_%02u%02u%02u",
      Now.Year,
      Now.Month,
      Now.Day,
      Now.Hour,
      Now.Minute,
      Now.Second
      );
  } else {
    AsciiSPrint (RunId, sizeof (RunId), "NO_RTC");
  }

  UnicodeSPrint (TempFileName, sizeof (TempFileName), L"tpm_clear_%a.tmp", RunId);
  TargetFileName = (Opts.OutputFileName != NULL) ? Opts.OutputFileName : DEFAULT_REPORT_FILENAME;

  ZeroMem (&Ev, sizeof (Ev));
  Ev.Presence.Required          = TRUE;
  Ev.Visibility.Required        = TRUE;
  Ev.Auth.Required              = TRUE;
  Ev.DictionaryAttack.Required  = TRUE;
  Ev.PersistentObjects.Required = TRUE;
  Ev.NvIndices.Required         = TRUE;
  Ev.SrkCheck.Required          = TRUE;

  ZeroMem (&Report, sizeof (Report));
  Report.Buf      = AllocateZeroPool (REPORT_BUFFER_SIZE);
  Report.Capacity = REPORT_BUFFER_SIZE;
  Handles         = AllocateZeroPool (sizeof (UINT32) * TPM_MAX_HANDLES_TRACKED);

  if (Report.Buf == NULL || Handles == NULL) {
    Print (L"ERROR: Out of memory.\n");
    if (Report.Buf != NULL) FreePool (Report.Buf);
    if (Handles != NULL) FreePool (Handles);
    return EFI_OUT_OF_RESOURCES;
  }

  ReportAppend (&Report, "================================================\r\n");
  ReportAppend (&Report, " TPM 2.0 CLEAR VERIFICATION REPORT\r\n");
  ReportAppend (&Report, "================================================\r\n");
  AsciiSPrint (Line, sizeof (Line), "REPORT_SCHEMA_VERSION  : %a\r\n", REPORT_SCHEMA_VERSION);
  ReportAppend (&Report, Line);
  AsciiSPrint (Line, sizeof (Line), "TOOL_VERSION           : %a\r\n", TOOL_VERSION);
  ReportAppend (&Report, Line);
  AsciiSPrint (Line, sizeof (Line), "VERIFICATION_PROFILE   : BASIC_OWNER_STATE\r\n");
  ReportAppend (&Report, Line);
  AsciiSPrint (Line, sizeof (Line), "RUN_ID                 : %a\r\n", RunId);
  ReportAppend (&Report, Line);
  AsciiSPrint (Line, sizeof (Line), "SUT_ID                 : %a\r\n", SutId);
  ReportAppend (&Report, Line);
  AsciiSPrint (Line, sizeof (Line), "RTC_VALID              : %a\r\n", RtcValid ? "YES" : "NO");
  ReportAppend (&Report, Line);
  AsciiSPrint (Line, sizeof (Line), "EXECUTION_TIME         : %a\r\n", TimeStr);
  ReportAppend (&Report, Line);
  ReportAppend (&Report, "EXECUTION_STAGE        : UEFI_PRE_OS\r\n");
  ReportAppend (&Report, "HIERARCHY_AUTH_POLICY  : NOT_VERIFIED\r\n");
  ReportAppend (&Report, "CLEAR_EVENT_PROVEN     : NO\r\n");
  ReportAppend (&Report, "STORAGE_SEED_CHANGE    : NOT_VERIFIED\r\n");
  ReportAppend (&Report, "OLD_KEY_USABILITY      : NOT_VERIFIED\r\n");
  ReportAppend (&Report, "PLATFORM_CONTENT       : NOT_VERIFIED\r\n");
  ReportAppend (&Report, "PHYSICAL_SANITIZATION  : NOT_VERIFIED\r\n\r\n");

  // [01] TPM Presence, Family & Visibility
  ReportAppend (&Report, "[01] TPM Presence, Identity & Visibility\r\n");
  Ev.Presence.Executed = TRUE;

  Status = gBS->LocateProtocol (&gEfiTcg2ProtocolGuid, NULL, (VOID **)&Tcg2Protocol);
  if (EFI_ERROR (Status)) {
    Ev.Presence.HasError = TRUE;
    AsciiSPrint (Line, sizeof (Line), "  EFI_TCG2_PROTOCOL: NOT FOUND (%r)\r\n", Status);
    ReportAppend (&Report, Line);
    goto EvaluateVerdict;
  }

  ZeroMem (&TcgCap, sizeof (TcgCap));
  TcgCap.Size = sizeof (EFI_TCG2_BOOT_SERVICE_CAPABILITY);
  Status = Tcg2Protocol->GetCapability (Tcg2Protocol, &TcgCap);
  if (EFI_ERROR (Status)) {
    Ev.Presence.HasError = TRUE;
    AsciiSPrint (Line, sizeof (Line), "  TCG2 GetCapability: ERROR (%r)\r\n", Status);
    ReportAppend (&Report, Line);
    goto EvaluateVerdict;
  }
  if (!TcgCap.TPMPresentFlag) {
    Ev.Presence.HasError = TRUE;
    ReportAppend (&Report, "  TPM Present      : NO\r\n");
    goto EvaluateVerdict;
  }

  TpmCtx.Protocol        = Tcg2Protocol;
  TpmCtx.MaxCommandSize  = TcgCap.MaxCommandSize;
  TpmCtx.MaxResponseSize = TcgCap.MaxResponseSize;

  AsciiSPrint (
    Line,
    sizeof (Line),
    "  TPM Present      : YES (MaxCmd=%u, MaxResp=%u)\r\n",
    TpmCtx.MaxCommandSize,
    TpmCtx.MaxResponseSize
    );
  ReportAppend (&Report, Line);

  Status = Tpm2GetProperty (&TpmCtx, TPM_PT_FAMILY_INDICATOR, &TpmFamily, &CmdRes);
  if (EFI_ERROR (Status) || TpmFamily != TPM_FAMILY_20) {
    Ev.Presence.HasError = TRUE;
    FormatCmdResultStr (&CmdRes, ErrStr, sizeof (ErrStr));
    AsciiSPrint (Line, sizeof (Line), "  TPM Family       : INVALID/ERROR (Val=0x%08X, %a)\r\n", TpmFamily, ErrStr);
    ReportAppend (&Report, Line);
  } else {
    AsciiSPrint (Line, sizeof (Line), "  TPM Family       : 2.0 (0x%08X)\r\n", TpmFamily);
    ReportAppend (&Report, Line);
  }

  if (!EFI_ERROR (Tpm2GetProperty (&TpmCtx, TPM_PT_MANUFACTURER, &TpmVendor, &CmdRes))) {
    AsciiSPrint (Line, sizeof (Line), "  TPM Manufacturer : 0x%08X\r\n", TpmVendor);
  } else {
    AsciiSPrint (Line, sizeof (Line), "  TPM Manufacturer : UNAVAILABLE\r\n");
  }
  ReportAppend (&Report, Line);

  if (!EFI_ERROR (Tpm2GetProperty (&TpmCtx, TPM_PT_FIRMWARE_VERSION_1, &TpmFwVer1, &CmdRes)) &&
      !EFI_ERROR (Tpm2GetProperty (&TpmCtx, TPM_PT_FIRMWARE_VERSION_2, &TpmFwVer2, &CmdRes)))
  {
    AsciiSPrint (Line, sizeof (Line), "  TPM Firmware Ver : 0x%08X.0x%08X\r\n", TpmFwVer1, TpmFwVer2);
  } else {
    AsciiSPrint (Line, sizeof (Line), "  TPM Firmware Ver : UNAVAILABLE\r\n");
  }
  ReportAppend (&Report, Line);

  Ev.Visibility.Executed = TRUE;
  Status = Tpm2GetProperty (&TpmCtx, TPM_PT_STARTUP_CLEAR, &StartupClear, &CmdRes);
  if (EFI_ERROR (Status)) {
    Ev.Visibility.HasError = TRUE;
    FormatCmdResultStr (&CmdRes, ErrStr, sizeof (ErrStr));
    AsciiSPrint (Line, sizeof (Line), "  STARTUP_CLEAR    : ERROR (%a)\r\n", ErrStr);
    ReportAppend (&Report, Line);
  } else {
    BOOLEAN  PhEnable   = (StartupClear & BIT0) != 0;
    BOOLEAN  ShEnable   = (StartupClear & BIT1) != 0;
    BOOLEAN  EhEnable   = (StartupClear & BIT2) != 0;
    BOOLEAN  PhEnableNv = (StartupClear & BIT3) != 0;

    AsciiSPrint (
      Line,
      sizeof (Line),
      "  STARTUP_CLEAR    : 0x%08X (ph=%d, sh=%d, eh=%d, phNV=%d)\r\n",
      StartupClear,
      PhEnable,
      ShEnable,
      EhEnable,
      PhEnableNv
      );
    ReportAppend (&Report, Line);
    if (!ShEnable || !EhEnable) {
      Ev.Visibility.HasError = TRUE;
    }
  }
  AsciiSPrint (Line, sizeof (Line), "  PRESENCE_RESULT  : %a\r\n", EvidenceStateToStr (&Ev.Presence));
  ReportAppend (&Report, Line);
  AsciiSPrint (Line, sizeof (Line), "  VISIBILITY_RES   : %a\r\n\r\n", EvidenceStateToStr (&Ev.Visibility));
  ReportAppend (&Report, Line);

  // [02] TPM Authorization Flags
  ReportAppend (&Report, "[02] TPM Authorization (TPM_PT_PERMANENT)\r\n");
  Ev.Auth.Executed = TRUE;
  Status = Tpm2GetProperty (&TpmCtx, TPM_PT_PERMANENT, &PermanentFlags, &CmdRes);
  if (EFI_ERROR (Status)) {
    Ev.Auth.HasError = TRUE;
    FormatCmdResultStr (&CmdRes, ErrStr, sizeof (ErrStr));
    AsciiSPrint (Line, sizeof (Line), "  Query Failed     : %a\r\n", ErrStr);
    ReportAppend (&Report, Line);
  } else {
    AsciiSPrint (Line, sizeof (Line), "  Raw Value        : 0x%08X\r\n", PermanentFlags);
    ReportAppend (&Report, Line);
    AsciiSPrint (Line, sizeof (Line), "  OwnerAuthSet     : %d\r\n", (PermanentFlags & BIT0) != 0);
    ReportAppend (&Report, Line);
    AsciiSPrint (Line, sizeof (Line), "  EndorseAuthSet   : %d\r\n", (PermanentFlags & BIT1) != 0);
    ReportAppend (&Report, Line);
    AsciiSPrint (Line, sizeof (Line), "  LockoutAuthSet   : %d\r\n", (PermanentFlags & BIT2) != 0);
    ReportAppend (&Report, Line);
    AsciiSPrint (Line, sizeof (Line), "  DisableClear     : %d\r\n", (PermanentFlags & BIT8) != 0);
    ReportAppend (&Report, Line);

    if ((PermanentFlags & TPM_AUTH_SET_MASK) != 0) {
      Ev.Auth.HasViolation = TRUE;
    }
  }
  AsciiSPrint (Line, sizeof (Line), "  RESULT           : %a\r\n\r\n", EvidenceStateToStr (&Ev.Auth));
  ReportAppend (&Report, Line);

  // [03] Dictionary Attack Status
  ReportAppend (&Report, "[03] Dictionary Attack Status\r\n");
  Ev.DictionaryAttack.Executed = TRUE;
  Status = Tpm2GetProperty (&TpmCtx, TPM_PT_LOCKOUT_COUNTER, &LockoutCounter, &CmdRes);
  if (EFI_ERROR (Status)) {
    Ev.DictionaryAttack.HasError = TRUE;
    FormatCmdResultStr (&CmdRes, ErrStr, sizeof (ErrStr));
    AsciiSPrint (Line, sizeof (Line), "  LockoutCounter   : ERROR (%a)\r\n", ErrStr);
    ReportAppend (&Report, Line);
  } else {
    AsciiSPrint (Line, sizeof (Line), "  Lockout Counter  : %u\r\n", LockoutCounter);
    ReportAppend (&Report, Line);
    if (LockoutCounter != 0) {
      Ev.DictionaryAttack.HasViolation = TRUE;
    }
  }

  if (Ev.Auth.HasError) {
    Ev.DictionaryAttack.HasError = TRUE;
    ReportAppend (&Report, "  In Lockout       : UNAVAILABLE (TPM_PT_PERMANENT failed)\r\n");
  } else {
    BOOLEAN  InLockout = (PermanentFlags & BIT9) != 0;
    AsciiSPrint (Line, sizeof (Line), "  In Lockout       : %a\r\n", InLockout ? "YES" : "NO");
    ReportAppend (&Report, Line);
    if (InLockout) {
      Ev.DictionaryAttack.HasViolation = TRUE;
    }
  }
  AsciiSPrint (Line, sizeof (Line), "  RESULT           : %a\r\n\r\n", EvidenceStateToStr (&Ev.DictionaryAttack));
  ReportAppend (&Report, Line);

  // [04] Persistent Objects Inventory + Mandatory Count CrossCheck
  ReportAppend (&Report, "[04] Persistent Objects (0x81000000+)\r\n");
  Ev.PersistentObjects.Executed = TRUE;

  Status = Tpm2GetProperty (&TpmCtx, TPM_PT_HR_PERSISTENT, &ExpectedPersCnt, &CmdRes);
  HavePersCnt = !EFI_ERROR (Status);
  if (!HavePersCnt) {
    Ev.PersistentObjects.HasError = TRUE;
    FormatCmdResultStr (&CmdRes, ErrStr, sizeof (ErrStr));
    AsciiSPrint (Line, sizeof (Line), "  HR_PERSISTENT    : ERROR (%a)\r\n", ErrStr);
    ReportAppend (&Report, Line);
  }

  Status = Tpm2EnumerateHandles (&TpmCtx, 0x81000000, Handles, TPM_MAX_HANDLES_TRACKED, &HandleCount, &CmdRes);
  if (EFI_ERROR (Status)) {
    Ev.PersistentObjects.HasError = TRUE;
    FormatCmdResultStr (&CmdRes, ErrStr, sizeof (ErrStr));
    AsciiSPrint (Line, sizeof (Line), "  Enumeration Error: %a\r\n", ErrStr);
    ReportAppend (&Report, Line);
  } else {
    for (Idx = 0; Idx < HandleCount; Idx++) {
      if (Handles[Idx] == TPM_SRK_HANDLE) {
        SrkInInventory = TRUE;
      }
      if (Handles[Idx] <= TPM_PERSISTENT_OWNER_MAX) {
        OwnerObjCount++;
        AsciiSPrint (Line, sizeof (Line), "    - 0x%08X [OWNER]\r\n", Handles[Idx]);
      } else {
        PlatObjCount++;
        AsciiSPrint (Line, sizeof (Line), "    - 0x%08X [PLATFORM]\r\n", Handles[Idx]);
      }
      ReportAppend (&Report, Line);
    }

    AsciiSPrint (Line, sizeof (Line), "  Owner Objects    : %u\r\n", OwnerObjCount);
    ReportAppend (&Report, Line);
    AsciiSPrint (Line, sizeof (Line), "  Platform Objects : %u\r\n", PlatObjCount);
    ReportAppend (&Report, Line);

    if (OwnerObjCount > 0) {
      Ev.PersistentObjects.HasViolation = TRUE;
    }
    if (HavePersCnt) {
      AsciiSPrint (Line, sizeof (Line), "  Count CrossCheck : Enum=%u vs HR_PERSISTENT=%u\r\n", HandleCount, ExpectedPersCnt);
      ReportAppend (&Report, Line);
      if (HandleCount != ExpectedPersCnt) {
        Ev.PersistentObjects.HasError = TRUE;
      }
    }
  }
  AsciiSPrint (Line, sizeof (Line), "  RESULT           : %a\r\n\r\n", EvidenceStateToStr (&Ev.PersistentObjects));
  ReportAppend (&Report, Line);

  // [05] NV Storage Classification + Mandatory Count CrossCheck
  ReportAppend (&Report, "[05] NV Storage Indices (0x01000000+)\r\n");
  Ev.NvIndices.Executed = TRUE;

  Status = Tpm2GetProperty (&TpmCtx, TPM_PT_HR_NV_INDEX, &ExpectedNvCnt, &CmdRes);
  HaveNvCnt = !EFI_ERROR (Status);
  if (!HaveNvCnt) {
    Ev.NvIndices.HasError = TRUE;
    FormatCmdResultStr (&CmdRes, ErrStr, sizeof (ErrStr));
    AsciiSPrint (Line, sizeof (Line), "  HR_NV_INDEX      : ERROR (%a)\r\n", ErrStr);
    ReportAppend (&Report, Line);
  }

  Status = Tpm2EnumerateHandles (&TpmCtx, 0x01000000, Handles, TPM_MAX_HANDLES_TRACKED, &HandleCount, &CmdRes);
  if (EFI_ERROR (Status)) {
    Ev.NvIndices.HasError = TRUE;
    FormatCmdResultStr (&CmdRes, ErrStr, sizeof (ErrStr));
    AsciiSPrint (Line, sizeof (Line), "  Enumeration Error: %a\r\n", ErrStr);
    ReportAppend (&Report, Line);
  } else {
    for (Idx = 0; Idx < HandleCount; Idx++) {
      UINT32  NvAttr = 0;
      UINT16  NvSize = 0;

      Status = Tpm2NvReadPublicInfo (&TpmCtx, Handles[Idx], &NvAttr, &NvSize, &CmdRes);
      if (EFI_ERROR (Status)) {
        NvErrCount++;
        Ev.NvIndices.HasError = TRUE;
        FormatCmdResultStr (&CmdRes, ErrStr, sizeof (ErrStr));
        AsciiSPrint (Line, sizeof (Line), "    - 0x%08X [ERROR: %a]\r\n", Handles[Idx], ErrStr);
      } else if ((NvAttr & TPMA_NV_PLATFORMCREATE_BIT) != 0) {
        PlatNvCount++;
        AsciiSPrint (Line, sizeof (Line), "    - 0x%08X [PLATFORM, Attr=0x%08X, Size=%u]\r\n", Handles[Idx], NvAttr, NvSize);
      } else {
        OwnerNvCount++;
        Ev.NvIndices.HasViolation = TRUE;
        AsciiSPrint (Line, sizeof (Line), "    - 0x%08X [OWNER, Attr=0x%08X, Size=%u]\r\n", Handles[Idx], NvAttr, NvSize);
      }
      ReportAppend (&Report, Line);
    }

    AsciiSPrint (Line, sizeof (Line), "  Owner NV Indices : %u\r\n", OwnerNvCount);
    ReportAppend (&Report, Line);
    AsciiSPrint (Line, sizeof (Line), "  Platform NV      : %u\r\n", PlatNvCount);
    ReportAppend (&Report, Line);
    AsciiSPrint (Line, sizeof (Line), "  NV Query Errors  : %u\r\n", NvErrCount);
    ReportAppend (&Report, Line);

    if (HaveNvCnt) {
      AsciiSPrint (Line, sizeof (Line), "  Count CrossCheck : Enum=%u vs HR_NV_INDEX=%u\r\n", HandleCount, ExpectedNvCnt);
      ReportAppend (&Report, Line);
      if (HandleCount != ExpectedNvCnt) {
        Ev.NvIndices.HasError = TRUE;
      }
    }
  }
  AsciiSPrint (Line, sizeof (Line), "  RESULT           : %a\r\n\r\n", EvidenceStateToStr (&Ev.NvIndices));
  ReportAppend (&Report, Line);

  // [06] Conventional SRK Handle Check
  AsciiSPrint (Line, sizeof (Line), "[06] Conventional SRK Handle Check (0x%08X)\r\n", TPM_SRK_HANDLE);
  ReportAppend (&Report, Line);
  Ev.SrkCheck.Executed = TRUE;

  Status = ReadPersistentObjectName (
             &TpmCtx,
             TPM_SRK_HANDLE,
             &SrkExists,
             &SrkMetaValid,
             &SrkNameAlg,
             SrkName,
             sizeof (SrkName),
             &SrkNameSize,
             &CmdRes
             );
  if (SrkExists) {
    Ev.SrkCheck.HasViolation = TRUE;
    AsciiSPrint (Line, sizeof (Line), "  Handle Exists    : YES (NameAlg=0x%04X, MetaValid=%d)\r\n", SrkNameAlg, SrkMetaValid);
    ReportAppend (&Report, Line);
    if (SrkMetaValid && !EFI_ERROR (FormatHexString (SrkName, SrkNameSize, HexStr, sizeof (HexStr)))) {
      AsciiSPrint (Line, sizeof (Line), "  Object Name (%uB) : %a\r\n", SrkNameSize, HexStr);
      ReportAppend (&Report, Line);
    }
  }
  if (EFI_ERROR (Status)) {
    Ev.SrkCheck.HasError = TRUE;
    FormatCmdResultStr (&CmdRes, ErrStr, sizeof (ErrStr));
    AsciiSPrint (Line, sizeof (Line), "  ReadPublic Error : %a\r\n", ErrStr);
    ReportAppend (&Report, Line);
  } else if (!SrkExists) {
    AsciiSPrint (Line, sizeof (Line), "  Handle Exists    : NO (TPM_RC=0x%08X)\r\n", CmdRes.TpmRc);
    ReportAppend (&Report, Line);
  }

  if (!Ev.PersistentObjects.HasError && SrkExists != SrkInInventory) {
    Ev.SrkCheck.HasError = TRUE;
    if (SrkInInventory) {
      Ev.SrkCheck.HasViolation = TRUE;
    }
    AsciiSPrint (
      Line,
      sizeof (Line),
      "  Consistency Error: ReadPublic Exists=%d vs Inventory=%d\r\n",
      SrkExists,
      SrkInInventory
      );
    ReportAppend (&Report, Line);
  }
  AsciiSPrint (Line, sizeof (Line), "  RESULT           : %a\r\n\r\n", EvidenceStateToStr (&Ev.SrkCheck));
  ReportAppend (&Report, Line);

EvaluateVerdict:
  {
    VERIFY_CHECK_EVIDENCE  *Checks[] = {
      &Ev.Presence,
      &Ev.Visibility,
      &Ev.Auth,
      &Ev.DictionaryAttack,
      &Ev.PersistentObjects,
      &Ev.NvIndices,
      &Ev.SrkCheck
    };

    for (Idx = 0; Idx < (sizeof (Checks) / sizeof (Checks[0])); Idx++) {
      if (Checks[Idx]->Required) {
        if (Checks[Idx]->HasViolation) {
          FailedChecks++;
        }
        if (!Checks[Idx]->Executed || Checks[Idx]->HasError) {
          ErrorChecks++;
        }
      }
    }
  }

  Complete = (ErrorChecks == 0);

  ReportAppend (&Report, "================================================\r\n");
  if (FailedChecks > 0) {
    ReportAppend (&Report, " VERIFICATION_RESULT   : FAIL\r\n");
    FinalStatus = EFI_ABORTED;
  } else if (ErrorChecks > 0) {
    ReportAppend (&Report, " VERIFICATION_RESULT   : ERROR\r\n");
    FinalStatus = EFI_DEVICE_ERROR;
  } else {
    ReportAppend (&Report, " VERIFICATION_RESULT   : BASIC PASS\r\n");
    FinalStatus = EFI_SUCCESS;
  }
  AsciiSPrint (Line, sizeof (Line), " VERIFICATION_COMPLETE : %a\r\n", Complete ? "YES" : "NO");
  ReportAppend (&Report, Line);
  AsciiSPrint (Line, sizeof (Line), " FAILED_CHECKS         : %u\r\n", FailedChecks);
  ReportAppend (&Report, Line);
  AsciiSPrint (Line, sizeof (Line), " ERROR_CHECKS          : %u\r\n", ErrorChecks);
  ReportAppend (&Report, Line);
  ReportAppend (&Report, "================================================\r\n");

  if (Report.Truncated) {
    ExportStatus = EFI_BUFFER_TOO_SMALL;
  } else {
    ExportStatus = PublishReportFileSafe (
                     ImageHandle,
                     TargetFileName,
                     TempFileName,
                     Opts.AllowOverwrite,
                     Report.Buf,
                     Report.Offset
                     );
  }

  if (EFI_ERROR (ExportStatus) && !EFI_ERROR (FinalStatus)) {
    FinalStatus = ExportStatus;
  }

  Print (L"\n--- RUN SUMMARY ---\n");
  Print (L"REPORT_EXPORT : %a (%r)\n", EFI_ERROR (ExportStatus) ? "ERROR" : "PASS", ExportStatus);
  Print (
    L"RUN_RESULT    : %a\n",
    (FinalStatus == EFI_SUCCESS) ? "PASS" : ((FailedChecks > 0) ? "FAIL" : "ERROR")
    );
  Print (L"EXIT_STATUS   : %r\n", FinalStatus);
  Print (L"REPORT_PATH   : %s\\%s\n", REPORT_DIR_NAME, TargetFileName);

  FreePool (Handles);
  FreePool (Report.Buf);
  return FinalStatus;
}
