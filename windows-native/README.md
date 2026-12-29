# Triad by Veklom — Windows Native Edition (`windows-native/`)

Uses **built-in Windows 11 OS primitives** instead of bundling redundant runtimes:

| Layer | Built-In Windows Native Primitive | Where Wired |
| :--- | :--- | :--- |
| **Zero-Copy IPC** | `CreateFileMappingW` + `MapViewOfFile` + `VirtualLock` (pinned 64B cache-line SHM ring) | `../triad-core/src/shm_ring.rs` |
| **Hard Memory-Budget Cap (RCPT-1428)** | Win32 **Job Objects** (`CreateJobObjectW` + `JOB_OBJECT_LIMIT_PROCESS_MEMORY` / `JOB_OBJECT_LIMIT_JOB_MEMORY`) + O(log R) sorted-range policy lookup | `../triad-core/src/win32_job_object.rs` & `verify-job-memory.ps1` |
| **Key Sealing at Rest** | Windows **DPAPI** (`System.Security.Cryptography.ProtectedData`, TPM-backed machine/user scope) | `seal-kms-dpapi.ps1` |
| **Background Daemon** | Windows **Service Control Manager (`sc.exe`)** / Scheduled Task with crash restart | `install-service.ps1` |
| **Native Desktop Window** | Built-in **Microsoft Edge WebView2** (`msedge.exe --app=http://127.0.0.1:7000`, zero 150 MB Electron bloat) | `launch-native-app.ps1` |
| **Audit & Telemetry** | Windows **Event Log** (`Application` / `TriadByVeklom` source) + SQLite WAL | `install-service.ps1` |
| **Trust & Distribution** | **Authenticode / Azure Trusted Signing** (`signtool.exe`) | `../scripts/package-release.ps1` & `.github/workflows/windows-native-release.yml` |

## Quick Start (Windows 11)
```powershell
# 1. Seal KMS keys into Windows DPAPI (zero plaintext keys on disk)
.\windows-native\seal-kms-dpapi.ps1

# 2. Launch native WebView2 desktop window against local :7000 engine
.\windows-native\launch-native-app.ps1

# 3. (Optional, Admin) Install as persistent Windows Service
.\windows-native\install-service.ps1
```
