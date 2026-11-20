//! Coleta de processos, serviços e inspeção sob demanda do executável associado (S1, ADR-020).
//! Usa menor privilégio (`PROCESS_QUERY_LIMITED_INFORMATION`), resolve APIs de diagnóstico e SCM
//! sob demanda via `GetProcAddress` para manter a tabela de imports do worker LPAC inalterada, e
//! preserva falhas de permissão como estados e lacunas explícitas (`WIN-01`).

use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};

use crate::domain::contract::{StageRecord, StageStatus};
use crate::domain::sentinel::{
    ArtifactRef, CollectionAccess, ProcessKey, ProcessRecord, ServiceRecord, link_process_tree,
};
use crate::signature::{self, Signature};

/// Limite máximo de bytes lidos para hash sob demanda no inspetor de processo (256 MiB).
pub const MAX_ARTIFACT_HASH_BYTES: u64 = 256 * 1024 * 1024;

/// Limite máximo de buffer ao enumerar serviços do Windows (4 MiB).
const MAX_SERVICE_BUFFER_BYTES: u32 = 4 * 1024 * 1024;

pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

#[cfg(windows)]
mod win_dyn {
    use core::ffi::c_void;
    use windows_sys::Win32::Foundation::{FILETIME, HANDLE};

    pub const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;
    pub const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    pub const SC_MANAGER_ENUMERATE_SERVICE: u32 = 0x0004;
    pub const SC_ENUM_PROCESS_INFO: i32 = 0;
    pub const SERVICE_WIN32: u32 = 0x0000_0030;
    pub const SERVICE_STATE_ALL: u32 = 0x0000_0003;
    pub const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;

    #[repr(C)]
    pub struct ProcessEntry32W {
        pub dw_size: u32,
        pub cnt_usage: u32,
        pub th32_process_id: u32,
        pub th32_default_heap_id: usize,
        pub th32_module_id: u32,
        pub cnt_threads: u32,
        pub th32_parent_process_id: u32,
        pub pc_pri_class_base: i32,
        pub dw_flags: u32,
        pub sz_exe_file: [u16; 260],
    }

    #[repr(C)]
    pub struct ProcessMemoryCounters {
        pub cb: u32,
        pub page_fault_count: u32,
        pub peak_working_set_size: usize,
        pub working_set_size: usize,
        pub quota_peak_paged_pool_usage: usize,
        pub quota_paged_pool_usage: usize,
        pub quota_peak_non_paged_pool_usage: usize,
        pub quota_non_paged_pool_usage: usize,
        pub pagefile_usage: usize,
        pub peak_pagefile_usage: usize,
    }

    #[repr(C)]
    pub struct ServiceStatusProcess {
        pub dw_service_type: u32,
        pub dw_current_state: u32,
        pub dw_controls_accepted: u32,
        pub dw_win32_exit_code: u32,
        pub dw_service_specific_exit_code: u32,
        pub dw_check_point: u32,
        pub dw_wait_hint: u32,
        pub dw_process_id: u32,
        pub dw_service_flags: u32,
    }

    #[repr(C)]
    pub struct EnumServiceStatusProcessW {
        pub lp_service_name: *mut u16,
        pub lp_display_name: *mut u16,
        pub service_status_process: ServiceStatusProcess,
    }

    pub type GetTickCount64Fn = unsafe extern "system" fn() -> u64;
    pub type CreateToolhelp32SnapshotFn = unsafe extern "system" fn(u32, u32) -> HANDLE;
    pub type Process32FirstWFn = unsafe extern "system" fn(HANDLE, *mut ProcessEntry32W) -> i32;
    pub type Process32NextWFn = unsafe extern "system" fn(HANDLE, *mut ProcessEntry32W) -> i32;
    pub type OpenProcessFn = unsafe extern "system" fn(u32, i32, u32) -> HANDLE;
    pub type GetProcessTimesFn = unsafe extern "system" fn(
        HANDLE,
        *mut FILETIME,
        *mut FILETIME,
        *mut FILETIME,
        *mut FILETIME,
    ) -> i32;
    pub type QueryFullProcessImageNameWFn =
        unsafe extern "system" fn(HANDLE, u32, *mut u16, *mut u32) -> i32;
    pub type K32GetProcessMemoryInfoFn =
        unsafe extern "system" fn(HANDLE, *mut ProcessMemoryCounters, u32) -> i32;

    pub type OpenSCManagerWFn =
        unsafe extern "system" fn(*const u16, *const u16, u32) -> *mut c_void;
    pub type EnumServicesStatusExWFn = unsafe extern "system" fn(
        *mut c_void,
        i32,
        u32,
        u32,
        *mut u8,
        u32,
        *mut u32,
        *mut u32,
        *mut u32,
        *const u16,
    ) -> i32;
    pub type CloseServiceHandleFn = unsafe extern "system" fn(*mut c_void) -> i32;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        pub fn LoadLibraryExW(
            lpLibFileName: *const u16,
            hFile: *mut c_void,
            dwFlags: u32,
        ) -> *mut c_void;
        pub fn GetProcAddress(hModule: *mut c_void, lpProcName: *const u8) -> *mut c_void;
    }

    pub unsafe fn load_dll(wide_name: &[u16]) -> Result<*mut c_void, String> {
        let h = unsafe {
            LoadLibraryExW(
                wide_name.as_ptr(),
                std::ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        };
        if h.is_null() {
            Err("LoadLibraryExW falhou".into())
        } else {
            Ok(h)
        }
    }

    pub unsafe fn resolve<F: Copy>(
        module: *mut c_void,
        symbol: &core::ffi::CStr,
    ) -> Result<F, String> {
        let ptr = unsafe { GetProcAddress(module, symbol.as_ptr().cast()) };
        if ptr.is_null() {
            Err(format!("símbolo ausente: {:?}", symbol))
        } else {
            Ok(unsafe { std::mem::transmute_copy::<*mut c_void, F>(&ptr) })
        }
    }
}

/// Identidade local do host e identificador aproximado do boot atual em segundos UTC.
pub fn host_identity() -> (String, u64) {
    let host_id = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "local-host".to_string());
    #[cfg(windows)]
    let uptime_ms = unsafe {
        let k32 = [
            b'k' as u16,
            b'e' as u16,
            b'r' as u16,
            b'n' as u16,
            b'e' as u16,
            b'l' as u16,
            b'3' as u16,
            b'2' as u16,
            b'.' as u16,
            b'd' as u16,
            b'l' as u16,
            b'l' as u16,
            0,
        ];
        win_dyn::load_dll(&k32)
            .and_then(|m| win_dyn::resolve::<win_dyn::GetTickCount64Fn>(m, c"GetTickCount64"))
            .map(|f| f())
            .unwrap_or(0)
    };
    #[cfg(not(windows))]
    let uptime_ms = 0u64;
    let boot_id = now_unix_ms().saturating_sub(uptime_ms) / 10_000;
    (host_id, boot_id)
}

/// Converte ticks de 100ns do Windows (desde 1601-01-01 UTC) para milissegundos Unix.
pub fn filetime_ticks_to_unix_ms(ticks_100ns: u64) -> u64 {
    const EPOCH_DIFF_100NS: u64 = 116_444_736_000_000_000;
    if ticks_100ns <= EPOCH_DIFF_100NS {
        0
    } else {
        (ticks_100ns - EPOCH_DIFF_100NS) / 10_000
    }
}

#[cfg(windows)]
fn utf16_nul_to_string(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

#[cfg(windows)]
pub fn collect_processes(
    host_id: &str,
    boot_id: u64,
) -> (Vec<ProcessRecord>, StageRecord, Vec<String>) {
    use win_dyn::{
        CreateToolhelp32SnapshotFn, GetProcessTimesFn, K32GetProcessMemoryInfoFn, OpenProcessFn,
        PROCESS_QUERY_LIMITED_INFORMATION, Process32FirstWFn, Process32NextWFn, ProcessEntry32W,
        ProcessMemoryCounters, QueryFullProcessImageNameWFn, TH32CS_SNAPPROCESS, load_dll, resolve,
    };
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER, FILETIME, GetLastError,
        INVALID_HANDLE_VALUE,
    };

    let mut processes = Vec::new();
    let mut gaps = Vec::new();

    let k32_name = [
        b'k' as u16,
        b'e' as u16,
        b'r' as u16,
        b'n' as u16,
        b'e' as u16,
        b'l' as u16,
        b'3' as u16,
        b'2' as u16,
        b'.' as u16,
        b'd' as u16,
        b'l' as u16,
        b'l' as u16,
        0,
    ];

    unsafe {
        let Ok(k32) = load_dll(&k32_name) else {
            return (
                processes,
                StageRecord {
                    tool_version: None,
                    duration_ms: None,
                    stage: "process_snapshot".into(),
                    status: StageStatus::Failed,
                    detail: Some("kernel32.dll indisponível".into()),
                },
                gaps,
            );
        };
        let (
            Ok(create_snap),
            Ok(p32_first),
            Ok(p32_next),
            Ok(open_proc),
            Ok(get_times),
            Ok(query_image),
        ) = (
            resolve::<CreateToolhelp32SnapshotFn>(k32, c"CreateToolhelp32Snapshot"),
            resolve::<Process32FirstWFn>(k32, c"Process32FirstW"),
            resolve::<Process32NextWFn>(k32, c"Process32NextW"),
            resolve::<OpenProcessFn>(k32, c"OpenProcess"),
            resolve::<GetProcessTimesFn>(k32, c"GetProcessTimes"),
            resolve::<QueryFullProcessImageNameWFn>(k32, c"QueryFullProcessImageNameW"),
        )
        else {
            return (
                processes,
                StageRecord {
                    tool_version: None,
                    duration_ms: None,
                    stage: "process_snapshot".into(),
                    status: StageStatus::Failed,
                    detail: Some("APIs Toolhelp32 ausentes em kernel32.dll".into()),
                },
                gaps,
            );
        };
        let get_mem = resolve::<K32GetProcessMemoryInfoFn>(k32, c"K32GetProcessMemoryInfo").ok();

        let snap = create_snap(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE || snap.is_null() {
            let code = GetLastError();
            let detail = format!("CreateToolhelp32Snapshot falhou (código Win32 {code})");
            gaps.push(detail.clone());
            return (
                processes,
                StageRecord {
                    tool_version: None,
                    duration_ms: None,
                    stage: "process_snapshot".into(),
                    status: StageStatus::Failed,
                    detail: Some(detail),
                },
                gaps,
            );
        }

        let mut entry: ProcessEntry32W = std::mem::zeroed();
        entry.dw_size = size_of::<ProcessEntry32W>() as u32;

        let mut has_item = p32_first(snap, &mut entry) != 0;
        let mut denied_count = 0usize;
        let mut protected_count = 0usize;
        let mut exited_count = 0usize;

        while has_item {
            let pid = entry.th32_process_id;
            let parent_pid = Some(entry.th32_parent_process_id);
            let name = utf16_nul_to_string(&entry.sz_exe_file);

            if pid == 0 || pid == 4 {
                protected_count += 1;
                processes.push(ProcessRecord {
                    key: ProcessKey {
                        host_id: host_id.to_string(),
                        boot_id,
                        pid,
                        created_at_unix_ms: 0,
                        process_guid: None,
                    },
                    parent_pid,
                    parent_key: None,
                    name,
                    image_path: None,
                    command_line_redacted: None,
                    user_time_ms: None,
                    kernel_time_ms: None,
                    working_set_bytes: None,
                    access: CollectionAccess::ProtectedProcess,
                    gaps: vec![
                        "processo de kernel do sistema sem imagem executável em modo usuário"
                            .into(),
                    ],
                    artifact: None,
                });
            } else {
                let handle = open_proc(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
                if handle.is_null() {
                    let err = GetLastError();
                    let (access, reason) = match err {
                        ERROR_ACCESS_DENIED => {
                            denied_count += 1;
                            (
                                CollectionAccess::AccessDenied,
                                "acesso negado a PROCESS_QUERY_LIMITED_INFORMATION (processo protegido ou de outra sessão)".to_string(),
                            )
                        }
                        ERROR_INVALID_PARAMETER => {
                            exited_count += 1;
                            (
                                CollectionAccess::ExitedDuringCollection,
                                "processo encerrou durante a coleta do snapshot".to_string(),
                            )
                        }
                        other => (
                            CollectionAccess::Failed,
                            format!("OpenProcess falhou (código Win32 {other})"),
                        ),
                    };
                    processes.push(ProcessRecord {
                        key: ProcessKey {
                            host_id: host_id.to_string(),
                            boot_id,
                            pid,
                            created_at_unix_ms: 0,
                            process_guid: None,
                        },
                        parent_pid,
                        parent_key: None,
                        name,
                        image_path: None,
                        command_line_redacted: None,
                        user_time_ms: None,
                        kernel_time_ms: None,
                        working_set_bytes: None,
                        access,
                        gaps: vec![reason],
                        artifact: None,
                    });
                } else {
                    let mut created: FILETIME = std::mem::zeroed();
                    let mut exited: FILETIME = std::mem::zeroed();
                    let mut kernel: FILETIME = std::mem::zeroed();
                    let mut user: FILETIME = std::mem::zeroed();
                    let mut created_at_unix_ms = 0u64;
                    let mut kernel_time_ms = None;
                    let mut user_time_ms = None;
                    let mut proc_gaps = Vec::new();

                    if get_times(handle, &mut created, &mut exited, &mut kernel, &mut user) != 0 {
                        let c_ticks = (u64::from(created.dwHighDateTime) << 32)
                            | u64::from(created.dwLowDateTime);
                        let k_ticks = (u64::from(kernel.dwHighDateTime) << 32)
                            | u64::from(kernel.dwLowDateTime);
                        let u_ticks =
                            (u64::from(user.dwHighDateTime) << 32) | u64::from(user.dwLowDateTime);
                        created_at_unix_ms = filetime_ticks_to_unix_ms(c_ticks);
                        kernel_time_ms = Some(k_ticks / 10_000);
                        user_time_ms = Some(u_ticks / 10_000);
                    } else {
                        proc_gaps.push("GetProcessTimes indisponível para este processo".into());
                    }

                    let mut path_buf = [0u16; 1024];
                    let mut path_len = path_buf.len() as u32;
                    let image_path = if query_image(handle, 0, path_buf.as_mut_ptr(), &mut path_len)
                        != 0
                        && (path_len as usize) <= path_buf.len()
                    {
                        Some(String::from_utf16_lossy(&path_buf[..path_len as usize]))
                    } else {
                        proc_gaps.push(
                            "caminho do executável indisponível (QueryFullProcessImageNameW)"
                                .into(),
                        );
                        None
                    };

                    let working_set_bytes = if let Some(mem_fn) = get_mem {
                        let mut mem: ProcessMemoryCounters = std::mem::zeroed();
                        mem.cb = size_of::<ProcessMemoryCounters>() as u32;
                        if mem_fn(handle, &mut mem, mem.cb) != 0 {
                            Some(mem.working_set_size as u64)
                        } else {
                            None
                        }
                    } else {
                        None
                    };

                    CloseHandle(handle);

                    processes.push(ProcessRecord {
                        key: ProcessKey {
                            host_id: host_id.to_string(),
                            boot_id,
                            pid,
                            created_at_unix_ms,
                            process_guid: None,
                        },
                        parent_pid,
                        parent_key: None,
                        name,
                        image_path,
                        command_line_redacted: None,
                        user_time_ms,
                        kernel_time_ms,
                        working_set_bytes,
                        access: CollectionAccess::Complete,
                        gaps: proc_gaps,
                        artifact: None,
                    });
                }
            }

            has_item = p32_next(snap, &mut entry) != 0;
        }

        CloseHandle(snap);

        if denied_count > 0 || protected_count > 0 || exited_count > 0 {
            gaps.push(format!(
                "cobertura parcial de processos: {denied_count} com acesso negado, {protected_count} de kernel/protegidos, {exited_count} encerrados durante a leitura"
            ));
        }
    }

    link_process_tree(&mut processes);
    let total = processes.len();
    let stage = StageRecord {
        tool_version: None,
        duration_ms: None,
        stage: "process_snapshot".into(),
        status: StageStatus::Completed,
        detail: Some(format!("{total} processos enumerados via Toolhelp32")),
    };
    (processes, stage, gaps)
}

#[cfg(not(windows))]
pub fn collect_processes(
    _host_id: &str,
    _boot_id: u64,
) -> (Vec<ProcessRecord>, StageRecord, Vec<String>) {
    (
        Vec::new(),
        StageRecord {
            tool_version: None,
            duration_ms: None,
            stage: "process_snapshot".into(),
            status: StageStatus::Unavailable,
            detail: Some("coleta Win32 disponível apenas no Windows".into()),
        },
        vec!["sistema operacional fora do escopo Windows".into()],
    )
}

#[cfg(windows)]
pub fn collect_services() -> (Vec<ServiceRecord>, StageRecord, Vec<String>) {
    use win_dyn::{
        CloseServiceHandleFn, EnumServiceStatusProcessW, EnumServicesStatusExWFn, OpenSCManagerWFn,
        SC_ENUM_PROCESS_INFO, SC_MANAGER_ENUMERATE_SERVICE, SERVICE_STATE_ALL, SERVICE_WIN32,
        load_dll, resolve,
    };
    use windows_sys::Win32::Foundation::{ERROR_MORE_DATA, GetLastError};

    let mut services = Vec::new();
    let mut gaps = Vec::new();

    let adv_name = [
        b'a' as u16,
        b'd' as u16,
        b'v' as u16,
        b'a' as u16,
        b'p' as u16,
        b'i' as u16,
        b'3' as u16,
        b'2' as u16,
        b'.' as u16,
        b'd' as u16,
        b'l' as u16,
        b'l' as u16,
        0,
    ];

    unsafe {
        let Ok(adv) = load_dll(&adv_name) else {
            return (
                services,
                StageRecord {
                    tool_version: None,
                    duration_ms: None,
                    stage: "service_inventory".into(),
                    status: StageStatus::Unavailable,
                    detail: Some("advapi32.dll indisponível".into()),
                },
                gaps,
            );
        };
        let (Ok(open_scm), Ok(enum_svc), Ok(close_scm)) = (
            resolve::<OpenSCManagerWFn>(adv, c"OpenSCManagerW"),
            resolve::<EnumServicesStatusExWFn>(adv, c"EnumServicesStatusExW"),
            resolve::<CloseServiceHandleFn>(adv, c"CloseServiceHandle"),
        ) else {
            return (
                services,
                StageRecord {
                    tool_version: None,
                    duration_ms: None,
                    stage: "service_inventory".into(),
                    status: StageStatus::Unavailable,
                    detail: Some("APIs SCM indisponíveis em advapi32.dll".into()),
                },
                gaps,
            );
        };

        let scm = open_scm(
            std::ptr::null(),
            std::ptr::null(),
            SC_MANAGER_ENUMERATE_SERVICE,
        );
        if scm.is_null() {
            let err = GetLastError();
            let detail = format!("OpenSCManagerW indisponível (código Win32 {err})");
            gaps.push(detail.clone());
            return (
                services,
                StageRecord {
                    tool_version: None,
                    duration_ms: None,
                    stage: "service_inventory".into(),
                    status: StageStatus::Unavailable,
                    detail: Some(detail),
                },
                gaps,
            );
        }

        let mut bytes_needed = 0u32;
        let mut count = 0u32;
        let mut resume_handle = 0u32;
        let _ = enum_svc(
            scm,
            SC_ENUM_PROCESS_INFO,
            SERVICE_WIN32,
            SERVICE_STATE_ALL,
            std::ptr::null_mut(),
            0,
            &mut bytes_needed,
            &mut count,
            &mut resume_handle,
            std::ptr::null(),
        );

        let err = GetLastError();
        if err != ERROR_MORE_DATA || bytes_needed == 0 || bytes_needed > MAX_SERVICE_BUFFER_BYTES {
            close_scm(scm);
            let status = if bytes_needed > MAX_SERVICE_BUFFER_BYTES {
                StageStatus::BudgetExceeded
            } else {
                StageStatus::Failed
            };
            let detail = format!(
                "EnumServicesStatusExW não pôde dimensionar buffer (bytes={bytes_needed}, código={err})"
            );
            gaps.push(detail.clone());
            return (
                services,
                StageRecord {
                    tool_version: None,
                    duration_ms: None,
                    stage: "service_inventory".into(),
                    status,
                    detail: Some(detail),
                },
                gaps,
            );
        }

        let mut buffer = vec![0u8; bytes_needed as usize];
        resume_handle = 0;
        let ok = enum_svc(
            scm,
            SC_ENUM_PROCESS_INFO,
            SERVICE_WIN32,
            SERVICE_STATE_ALL,
            buffer.as_mut_ptr(),
            bytes_needed,
            &mut bytes_needed,
            &mut count,
            &mut resume_handle,
            std::ptr::null(),
        );
        close_scm(scm);

        if ok == 0 {
            let code = GetLastError();
            let detail = format!("EnumServicesStatusExW falhou (código Win32 {code})");
            gaps.push(detail.clone());
            return (
                services,
                StageRecord {
                    tool_version: None,
                    duration_ms: None,
                    stage: "service_inventory".into(),
                    status: StageStatus::Failed,
                    detail: Some(detail),
                },
                gaps,
            );
        }

        let entries = std::slice::from_raw_parts(
            buffer.as_ptr().cast::<EnumServiceStatusProcessW>(),
            count as usize,
        );
        for item in entries {
            let name = pwstr_to_string(item.lp_service_name);
            let display_name = pwstr_to_string(item.lp_display_name);
            let state = match item.service_status_process.dw_current_state {
                1 => "stopped",
                2 => "start_pending",
                3 => "stop_pending",
                4 => "running",
                5 => "continue_pending",
                6 => "pause_pending",
                7 => "paused",
                _ => "unknown",
            }
            .to_string();
            let pid = if item.service_status_process.dw_process_id > 0 {
                Some(item.service_status_process.dw_process_id)
            } else {
                None
            };
            services.push(ServiceRecord {
                name,
                display_name,
                state,
                pid,
                process_key: None,
            });
        }
    }

    let total = services.len();
    (
        services,
        StageRecord {
            tool_version: None,
            duration_ms: None,
            stage: "service_inventory".into(),
            status: StageStatus::Completed,
            detail: Some(format!("{total} serviços Win32 enumerados")),
        },
        gaps,
    )
}

#[cfg(windows)]
unsafe fn pwstr_to_string(ptr: *mut u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    unsafe {
        while len < 512 && *ptr.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
    }
}

#[cfg(not(windows))]
pub fn collect_services() -> (Vec<ServiceRecord>, StageRecord, Vec<String>) {
    (
        Vec::new(),
        StageRecord {
            tool_version: None,
            duration_ms: None,
            stage: "service_inventory".into(),
            status: StageStatus::Unavailable,
            detail: Some("inventário de serviços disponível apenas no Windows".into()),
        },
        Vec::new(),
    )
}

/// Inspeciona sob demanda o executável em disco de um processo: calcula SHA-256 sob orçamento,
/// verifica assinatura Authenticode offline (`WinVerifyTrust`, ADR-012) e detecta se o arquivo em
/// disco foi modificado após o horário de criação do processo (`ADR-020`).
pub fn inspect_process_artifact(proc: &ProcessRecord) -> Result<ArtifactRef, String> {
    let locator = proc.image_path.as_deref().ok_or_else(|| {
        format!(
            "processo {} (PID {}) não possui caminho de executável acessível",
            proc.name, proc.key.pid
        )
    })?;
    inspect_file_artifact(Path::new(locator), proc.key.created_at_unix_ms)
}

pub fn inspect_file_artifact(
    path: &Path,
    process_created_at_unix_ms: u64,
) -> Result<ArtifactRef, String> {
    let observed_at_unix_ms = now_unix_ms();
    let mut file = File::open(path)
        .map_err(|e| format!("não foi possível abrir {}: {}", path.display(), e.kind()))?;
    let meta = file.metadata().map_err(|e| {
        format!(
            "metadados indisponíveis para {}: {}",
            path.display(),
            e.kind()
        )
    })?;
    let size = meta.len();

    let modified_unix_ms = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(0))
        .unwrap_or(0);

    // Margem de 2s para granularidade de timestamp do sistema de arquivos.
    let disk_modified_after_start = process_created_at_unix_ms > 0
        && modified_unix_ms > process_created_at_unix_ms.saturating_add(2_000);

    let sha256 = if size <= MAX_ARTIFACT_HASH_BYTES {
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 64 * 1024];
        let mut total = 0u64;
        loop {
            let n = file
                .read(&mut buf)
                .map_err(|e| format!("erro de leitura em {}: {}", path.display(), e.kind()))?;
            if n == 0 {
                break;
            }
            total += n as u64;
            if total > MAX_ARTIFACT_HASH_BYTES {
                return Err("arquivo cresceu além do orçamento de hash".into());
            }
            hasher.update(&buf[..n]);
        }
        Some(format!("{:x}", hasher.finalize()))
    } else {
        None
    };

    let sig = signature::verify(&file);
    let (signature_status, signer) = match sig {
        Signature::Valid { signer } => (Some("valid".to_string()), Some(signer)),
        Signature::Unsigned => (Some("unsigned".to_string()), None),
        Signature::BadDigest => (Some("bad_digest".to_string()), None),
        Signature::Untrusted { code } => (Some(format!("untrusted:0x{code:08X}")), None),
    };

    Ok(ArtifactRef {
        locator: path.display().to_string(),
        observed_at_unix_ms,
        size: Some(size),
        sha256,
        signature_status,
        signer,
        disk_modified_after_start,
        scanner_result_id: None,
    })
}
