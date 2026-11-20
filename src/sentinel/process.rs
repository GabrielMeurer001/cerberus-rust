//! Coleta de processos, serviços e inspeção sob demanda do executável associado (S1, ADR-020).
//! Usa menor privilégio (`PROCESS_QUERY_LIMITED_INFORMATION`), resolve APIs de diagnóstico e SCM
//! sob demanda via `GetProcAddress` para manter a tabela de imports do worker LPAC inalterada, e
//! preserva falhas de permissão como estados e lacunas explícitas (`WIN-01`).

use std::collections::HashMap;
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};

use crate::domain::contract::{StageRecord, StageStatus};
use crate::domain::sentinel::{
    ArtifactRef, CollectionAccess, DriverRecord, ProcessKey, ProcessModuleRecord, ProcessRecord,
    ServiceRecord, link_process_tree, normalize_windows_device_path,
};
use crate::signature::{self, Signature};

/// Limite máximo de bytes lidos para hash sob demanda no inspetor de processo (256 MiB).
pub const MAX_ARTIFACT_HASH_BYTES: u64 = 256 * 1024 * 1024;

/// Limite máximo de buffer ao enumerar serviços/drivers do Windows (4 MiB).
const MAX_SERVICE_BUFFER_BYTES: u32 = 4 * 1024 * 1024;

/// Limites de orçamento para módulos e regiões de memória de um processo inspecionado.
const MAX_PROCESS_MODULES: usize = 512;
const MAX_MODULE_ARTIFACTS: usize = 64;
const MAX_MEMORY_REGIONS: usize = 4_096;
const MAX_DRIVER_ARTIFACTS: usize = 32;

pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

#[cfg(windows)]
mod win_api {
    use core::ffi::c_void;
    use windows_sys::Win32::Foundation::{FILETIME, HANDLE};

    pub const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;
    pub const TH32CS_SNAPMODULE: u32 = 0x0000_0008;
    pub const TH32CS_SNAPMODULE32: u32 = 0x0000_0010;
    pub const PROCESS_QUERY_INFORMATION: u32 = 0x0400;
    pub const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    pub const SC_MANAGER_ENUMERATE_SERVICE: u32 = 0x0004;
    pub const SERVICE_QUERY_CONFIG: u32 = 0x0001;
    pub const SC_ENUM_PROCESS_INFO: i32 = 0;
    pub const SERVICE_WIN32: u32 = 0x0000_0030;
    pub const SERVICE_DRIVER: u32 = 0x0000_000B;
    pub const SERVICE_STATE_ALL: u32 = 0x0000_0003;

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
    pub struct ModuleEntry32W {
        pub dw_size: u32,
        pub th32_module_id: u32,
        pub th32_process_id: u32,
        pub glblcnt_usage: u32,
        pub proccnt_usage: u32,
        pub mod_base_addr: *mut u8,
        pub mod_base_size: u32,
        pub h_module: *mut c_void,
        pub sz_module: [u16; 256],
        pub sz_exe_path: [u16; 260],
    }

    #[repr(C)]
    pub struct MemoryBasicInformation {
        pub base_address: *mut c_void,
        pub allocation_base: *mut c_void,
        pub allocation_protect: u32,
        pub partition_id: u16,
        pub region_size: usize,
        pub state: u32,
        pub protect: u32,
        pub mem_type: u32,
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

    #[repr(C)]
    pub struct QueryServiceConfigW {
        pub dw_service_type: u32,
        pub dw_start_type: u32,
        pub dw_error_control: u32,
        pub lp_binary_path_name: *mut u16,
        pub lp_load_order_group: *mut u16,
        pub dw_tag_id: u32,
        pub lp_dependencies: *mut u16,
        pub lp_service_start_name: *mut u16,
        pub lp_display_name: *mut u16,
    }

    pub type GetTickCount64Fn = unsafe extern "system" fn() -> u64;
    pub type GetWindowsDirectoryWFn = unsafe extern "system" fn(*mut u16, u32) -> u32;
    pub type CreateToolhelp32SnapshotFn = unsafe extern "system" fn(u32, u32) -> HANDLE;
    pub type Process32FirstWFn = unsafe extern "system" fn(HANDLE, *mut ProcessEntry32W) -> i32;
    pub type Process32NextWFn = unsafe extern "system" fn(HANDLE, *mut ProcessEntry32W) -> i32;
    pub type Module32FirstWFn = unsafe extern "system" fn(HANDLE, *mut ModuleEntry32W) -> i32;
    pub type Module32NextWFn = unsafe extern "system" fn(HANDLE, *mut ModuleEntry32W) -> i32;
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
    pub type VirtualQueryExFn = unsafe extern "system" fn(
        HANDLE,
        *const c_void,
        *mut MemoryBasicInformation,
        usize,
    ) -> usize;
    pub type K32EnumDeviceDriversFn =
        unsafe extern "system" fn(*mut *mut c_void, u32, *mut u32) -> i32;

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
    pub type OpenServiceWFn =
        unsafe extern "system" fn(*mut c_void, *const u16, u32) -> *mut c_void;
    pub type QueryServiceConfigWFn =
        unsafe extern "system" fn(*mut c_void, *mut u8, u32, *mut u32) -> i32;
    pub type CloseServiceHandleFn = unsafe extern "system" fn(*mut c_void) -> i32;
}

/// Identidade local do host e identificador aproximado do boot atual em segundos UTC.
pub fn host_identity() -> (String, u64) {
    let host_id = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "local-host".to_string());
    #[cfg(windows)]
    let uptime_ms = unsafe {
        crate::sentinel::win_dyn::load_dll(&crate::sentinel::win_dyn::to_wide("kernel32.dll"))
            .and_then(|m| {
                crate::sentinel::win_dyn::resolve::<win_api::GetTickCount64Fn>(m, c"GetTickCount64")
            })
            .map(|f| f())
            .unwrap_or(0)
    };
    #[cfg(not(windows))]
    let uptime_ms = 0u64;
    let boot_id = now_unix_ms().saturating_sub(uptime_ms) / 10_000;
    (host_id, boot_id)
}

#[cfg(windows)]
pub fn windows_directory() -> String {
    unsafe {
        let mut buf = [0u16; 260];
        if let Ok(k32) =
            crate::sentinel::win_dyn::load_dll(&crate::sentinel::win_dyn::to_wide("kernel32.dll"))
            && let Ok(get_win) = crate::sentinel::win_dyn::resolve::<win_api::GetWindowsDirectoryWFn>(
                k32,
                c"GetWindowsDirectoryW",
            )
        {
            let len = get_win(buf.as_mut_ptr(), buf.len() as u32) as usize;
            if len > 0 && len < buf.len() {
                return String::from_utf16_lossy(&buf[..len]);
            }
        }
    }
    std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string())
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
#[allow(clippy::too_many_lines)]
pub fn collect_processes(
    host_id: &str,
    boot_id: u64,
) -> (Vec<ProcessRecord>, StageRecord, Vec<String>) {
    use crate::sentinel::win_dyn::{load_dll, resolve, to_wide, utf16_nul_to_string};
    use win_api::{
        CreateToolhelp32SnapshotFn, GetProcessTimesFn, K32GetProcessMemoryInfoFn, OpenProcessFn,
        PROCESS_QUERY_LIMITED_INFORMATION, Process32FirstWFn, Process32NextWFn, ProcessEntry32W,
        ProcessMemoryCounters, QueryFullProcessImageNameWFn, TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER, FILETIME, GetLastError,
        INVALID_HANDLE_VALUE,
    };

    let mut processes = Vec::new();
    let mut gaps = Vec::new();

    unsafe {
        let Ok(k32) = load_dll(&to_wide("kernel32.dll")) else {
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
                    modules: Vec::new(),
                    unbacked_exec_regions: None,
                    rwx_regions: None,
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
                        modules: Vec::new(),
                        unbacked_exec_regions: None,
                        rwx_regions: None,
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
                        modules: Vec::new(),
                        unbacked_exec_regions: None,
                        rwx_regions: None,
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
fn scm_state_name(dw_current_state: u32) -> &'static str {
    match dw_current_state {
        1 => "stopped",
        2 => "start_pending",
        3 => "stop_pending",
        4 => "running",
        5 => "continue_pending",
        6 => "pause_pending",
        7 => "paused",
        _ => "unknown",
    }
}

#[cfg(windows)]
struct ScmRawEntry {
    name: String,
    display_name: String,
    state: String,
    pid: Option<u32>,
    image_path: Option<String>,
}

#[cfg(windows)]
fn enum_scm_entries(
    stage_name: &str,
    service_type: u32,
    resolve_paths: bool,
) -> (Vec<ScmRawEntry>, StageRecord, Vec<String>) {
    use crate::sentinel::win_dyn::{load_dll, pwstr_to_string, resolve, to_wide};
    use win_api::{
        CloseServiceHandleFn, EnumServiceStatusProcessW, EnumServicesStatusExWFn, OpenSCManagerWFn,
        OpenServiceWFn, QueryServiceConfigW, QueryServiceConfigWFn, SC_ENUM_PROCESS_INFO,
        SC_MANAGER_ENUMERATE_SERVICE, SERVICE_QUERY_CONFIG, SERVICE_STATE_ALL,
    };
    use windows_sys::Win32::Foundation::{
        ERROR_INSUFFICIENT_BUFFER, ERROR_MORE_DATA, GetLastError,
    };

    let mut out = Vec::new();
    let mut gaps = Vec::new();
    let fail_stage = |status: StageStatus, detail: String| StageRecord {
        tool_version: None,
        duration_ms: None,
        stage: stage_name.into(),
        status,
        detail: Some(detail),
    };

    unsafe {
        let Ok(adv) = load_dll(&to_wide("advapi32.dll")) else {
            return (
                out,
                fail_stage(StageStatus::Unavailable, "advapi32.dll indisponível".into()),
                gaps,
            );
        };
        let (Ok(open_scm), Ok(enum_svc), Ok(close_scm)) = (
            resolve::<OpenSCManagerWFn>(adv, c"OpenSCManagerW"),
            resolve::<EnumServicesStatusExWFn>(adv, c"EnumServicesStatusExW"),
            resolve::<CloseServiceHandleFn>(adv, c"CloseServiceHandle"),
        ) else {
            return (
                out,
                fail_stage(
                    StageStatus::Unavailable,
                    "APIs SCM indisponíveis em advapi32.dll".into(),
                ),
                gaps,
            );
        };
        let open_svc = resolve::<OpenServiceWFn>(adv, c"OpenServiceW").ok();
        let query_cfg = resolve::<QueryServiceConfigWFn>(adv, c"QueryServiceConfigW").ok();

        let scm = open_scm(
            std::ptr::null(),
            std::ptr::null(),
            SC_MANAGER_ENUMERATE_SERVICE,
        );
        if scm.is_null() {
            let err = GetLastError();
            let detail = format!("OpenSCManagerW indisponível (código Win32 {err})");
            gaps.push(detail.clone());
            return (out, fail_stage(StageStatus::Unavailable, detail), gaps);
        }

        let mut bytes_needed = 0u32;
        let mut count = 0u32;
        let mut resume_handle = 0u32;
        let _ = enum_svc(
            scm,
            SC_ENUM_PROCESS_INFO,
            service_type,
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
            return (out, fail_stage(status, detail), gaps);
        }

        let mut buffer = vec![0u8; bytes_needed as usize];
        resume_handle = 0;
        let ok = enum_svc(
            scm,
            SC_ENUM_PROCESS_INFO,
            service_type,
            SERVICE_STATE_ALL,
            buffer.as_mut_ptr(),
            bytes_needed,
            &mut bytes_needed,
            &mut count,
            &mut resume_handle,
            std::ptr::null(),
        );
        if ok == 0 {
            let code = GetLastError();
            close_scm(scm);
            let detail = format!("EnumServicesStatusExW falhou (código Win32 {code})");
            gaps.push(detail.clone());
            return (out, fail_stage(StageStatus::Failed, detail), gaps);
        }

        let win_dir = windows_directory();
        let entries = std::slice::from_raw_parts(
            buffer.as_ptr().cast::<EnumServiceStatusProcessW>(),
            count as usize,
        );
        let mut denied_cfg = 0usize;
        for item in entries {
            let name = pwstr_to_string(item.lp_service_name, 512);
            let display_name = pwstr_to_string(item.lp_display_name, 512);
            let state = scm_state_name(item.service_status_process.dw_current_state).to_string();
            let pid = (item.service_status_process.dw_process_id > 0)
                .then_some(item.service_status_process.dw_process_id);

            let mut image_path = None;
            if resolve_paths && let (Some(open_s), Some(q_cfg)) = (open_svc, query_cfg) {
                let wide_name = to_wide(&name);
                let svc_handle = open_s(scm, wide_name.as_ptr(), SERVICE_QUERY_CONFIG);
                if svc_handle.is_null() {
                    denied_cfg += 1;
                } else {
                    let mut needed = 0u32;
                    let _ = q_cfg(svc_handle, std::ptr::null_mut(), 0, &mut needed);
                    if GetLastError() == ERROR_INSUFFICIENT_BUFFER
                        && needed >= size_of::<QueryServiceConfigW>() as u32
                        && needed <= 32 * 1024
                    {
                        let mut cfg_buf = vec![0u8; needed as usize];
                        if q_cfg(svc_handle, cfg_buf.as_mut_ptr(), needed, &mut needed) != 0 {
                            let cfg = &*(cfg_buf.as_ptr().cast::<QueryServiceConfigW>());
                            let raw = pwstr_to_string(cfg.lp_binary_path_name, 1024);
                            if !raw.is_empty() {
                                image_path = Some(normalize_windows_device_path(&raw, &win_dir));
                            }
                        }
                    }
                    close_scm(svc_handle);
                }
            }
            out.push(ScmRawEntry {
                name,
                display_name,
                state,
                pid,
                image_path,
            });
        }
        close_scm(scm);
        if denied_cfg > 0 {
            gaps.push(format!(
                "{denied_cfg} driver(s)/serviço(s) negaram QueryServiceConfigW (cobertura parcial de caminho)"
            ));
        }
    }

    let total = out.len();
    (
        out,
        StageRecord {
            tool_version: None,
            duration_ms: None,
            stage: stage_name.into(),
            status: StageStatus::Completed,
            detail: Some(format!("{total} registros SCM enumerados")),
        },
        gaps,
    )
}

#[cfg(windows)]
pub fn collect_services() -> (Vec<ServiceRecord>, StageRecord, Vec<String>) {
    let (raw, mut stage, gaps) =
        enum_scm_entries("service_inventory", win_api::SERVICE_WIN32, false);
    let services: Vec<ServiceRecord> = raw
        .into_iter()
        .map(|item| ServiceRecord {
            name: item.name,
            display_name: item.display_name,
            state: item.state,
            pid: item.pid,
            process_key: None,
        })
        .collect();
    if stage.status == StageStatus::Completed {
        stage.detail = Some(format!("{} serviços Win32 enumerados", services.len()));
    }
    (services, stage, gaps)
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

type CachedArtifactInfo = (Option<String>, Option<String>, Option<String>);

fn inspect_cached_full(
    path_str: &str,
    budget: &mut usize,
    cache: &mut HashMap<String, CachedArtifactInfo>,
) -> CachedArtifactInfo {
    if let Some(cached) = cache.get(path_str) {
        return cached.clone();
    }
    if *budget == 0 {
        return (None, None, None);
    }
    *budget -= 1;
    let entry = match inspect_file_artifact(Path::new(path_str), 0) {
        Ok(art) => (art.sha256, art.signature_status, art.signer),
        Err(_) => (None, None, None),
    };
    cache.insert(path_str.to_string(), entry.clone());
    entry
}

/// Enumera drivers do sistema via SCM (`SERVICE_DRIVER`) e verifica assinatura para drivers fora de
/// `Windows\System32\drivers\` (sob orçamento). Também testa se endereços de kernel via
/// `K32EnumDeviceDrivers` estão mascarados (KASLR sem elevação) para registrar lacuna explícita.
#[cfg(windows)]
pub fn collect_drivers() -> (Vec<DriverRecord>, StageRecord, Vec<String>) {
    use crate::sentinel::win_dyn::{load_dll, resolve, to_wide};
    use win_api::K32EnumDeviceDriversFn;

    let (raw, mut stage, mut gaps) =
        enum_scm_entries("driver_inventory", win_api::SERVICE_DRIVER, true);
    let win_dir = windows_directory().to_ascii_lowercase();
    let system_drivers_prefix = format!("{win_dir}\\system32\\drivers\\");

    // Verifica se `K32EnumDeviceDrivers` devolve apenas endereços nulos (comportamento sem Admin no Windows 11 24H2+).
    unsafe {
        if let Ok(k32) = load_dll(&to_wide("kernel32.dll"))
            && let Ok(enum_drv) = resolve::<K32EnumDeviceDriversFn>(k32, c"K32EnumDeviceDrivers")
        {
            let mut needed = 0u32;
            if enum_drv(std::ptr::null_mut(), 0, &mut needed) != 0 && needed > 0 {
                let slots = ((needed as usize) / size_of::<*mut core::ffi::c_void>()).min(512);
                if slots > 0 {
                    let mut bases = vec![std::ptr::null_mut(); slots];
                    let mut needed2 = 0u32;
                    if enum_drv(
                        bases.as_mut_ptr(),
                        (slots * size_of::<*mut core::ffi::c_void>()) as u32,
                        &mut needed2,
                    ) != 0
                        && bases.iter().all(|b| b.is_null())
                    {
                        gaps.push("endereços base de kernel via EnumDeviceDrivers restritos sem elevação; inventário obtido via SCM (SERVICE_DRIVER)".into());
                    }
                }
            }
        }
    }

    let mut artifact_budget = MAX_DRIVER_ARTIFACTS;
    let mut cache: HashMap<String, CachedArtifactInfo> = HashMap::new();
    let mut drivers = Vec::with_capacity(raw.len());
    for item in raw {
        let mut sha256 = None;
        let mut signature_status = None;
        let mut signer = None;
        if let Some(path_str) = &item.image_path {
            let lower = path_str.to_ascii_lowercase();
            let outside_inbox = !lower.starts_with(&system_drivers_prefix);
            if outside_inbox && item.state == "running" {
                (sha256, signature_status, signer) =
                    inspect_cached_full(path_str, &mut artifact_budget, &mut cache);
            }
        }
        drivers.push(DriverRecord {
            name: item.name,
            display_name: item.display_name,
            state: item.state,
            image_path: item.image_path,
            sha256,
            signature_status,
            signer,
            source: "scm:EnumServicesStatusExW".into(),
        });
    }
    drivers.sort_by(|a, b| a.name.cmp(&b.name));
    if stage.status == StageStatus::Completed {
        stage.detail = Some(format!(
            "{} drivers enumerados via SCM ({} em execução)",
            drivers.len(),
            drivers.iter().filter(|d| d.state == "running").count()
        ));
    }
    (drivers, stage, gaps)
}

#[cfg(not(windows))]
pub fn collect_drivers() -> (Vec<DriverRecord>, StageRecord, Vec<String>) {
    (
        Vec::new(),
        StageRecord {
            tool_version: None,
            duration_ms: None,
            stage: "driver_inventory".into(),
            status: StageStatus::Unavailable,
            detail: Some("inventário de drivers disponível apenas no Windows".into()),
        },
        Vec::new(),
    )
}

/// Coleta módulos (DLLs) via `TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32` e conta regiões privadas
/// executáveis via `VirtualQueryEx` (`PROCESS_QUERY_INFORMATION`, sem ler bytes de memória).
#[cfg(windows)]
pub fn collect_process_modules_and_memory(
    pid: u32,
) -> (
    Vec<ProcessModuleRecord>,
    Option<u32>,
    Option<u32>,
    Vec<String>,
) {
    use crate::sentinel::win_dyn::{load_dll, resolve, to_wide, utf16_nul_to_string};
    use win_api::{
        CreateToolhelp32SnapshotFn, MemoryBasicInformation, Module32FirstWFn, Module32NextWFn,
        ModuleEntry32W, OpenProcessFn, PROCESS_QUERY_INFORMATION, TH32CS_SNAPMODULE,
        TH32CS_SNAPMODULE32, VirtualQueryExFn,
    };
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_ACCESS_DENIED, ERROR_BAD_LENGTH, ERROR_PARTIAL_COPY, GetLastError,
        INVALID_HANDLE_VALUE,
    };

    const MEM_COMMIT: u32 = 0x1000;
    const MEM_PRIVATE: u32 = 0x2_0000;
    const PAGE_EXECUTE: u32 = 0x10;
    const PAGE_EXECUTE_READ: u32 = 0x20;
    const PAGE_EXECUTE_READWRITE: u32 = 0x40;
    const PAGE_EXECUTE_WRITECOPY: u32 = 0x80;

    let mut modules = Vec::new();
    let mut unbacked_exec = None;
    let mut rwx_regions = None;
    let mut gaps = Vec::new();
    let win_sys32 = format!("{}\\system32\\", windows_directory().to_ascii_lowercase());

    unsafe {
        let Ok(k32) = load_dll(&to_wide("kernel32.dll")) else {
            gaps.push("kernel32.dll indisponível para leitura de módulos".into());
            return (modules, unbacked_exec, rwx_regions, gaps);
        };
        let (Ok(create_snap), Ok(m32_first), Ok(m32_next)) = (
            resolve::<CreateToolhelp32SnapshotFn>(k32, c"CreateToolhelp32Snapshot"),
            resolve::<Module32FirstWFn>(k32, c"Module32FirstW"),
            resolve::<Module32NextWFn>(k32, c"Module32NextW"),
        ) else {
            gaps.push("APIs de módulos ausentes em kernel32.dll".into());
            return (modules, unbacked_exec, rwx_regions, gaps);
        };

        // `ERROR_BAD_LENGTH` pode ocorrer transitoriamente enquanto o loader inicializa o processo.
        let mut snap = INVALID_HANDLE_VALUE;
        let mut snap_err = 0u32;
        for _ in 0..3 {
            snap = create_snap(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
            if snap != INVALID_HANDLE_VALUE && !snap.is_null() {
                break;
            }
            snap_err = GetLastError();
            if snap_err != ERROR_BAD_LENGTH {
                break;
            }
        }

        if snap == INVALID_HANDLE_VALUE || snap.is_null() {
            let reason = match snap_err {
                ERROR_ACCESS_DENIED => {
                    "módulos do processo indisponíveis: acesso negado (processo protegido/elevado)"
                        .into()
                }
                ERROR_PARTIAL_COPY => {
                    "módulos do processo indisponíveis: processo em inicialização ou proteção incompatível (ERROR_PARTIAL_COPY)"
                        .into()
                }
                other => format!("CreateToolhelp32Snapshot(MODULE) falhou (código Win32 {other})"),
            };
            gaps.push(reason);
        } else {
            let mut me: ModuleEntry32W = std::mem::zeroed();
            me.dw_size = size_of::<ModuleEntry32W>() as u32;
            let mut ok = m32_first(snap, &mut me) != 0;
            let mut truncated = false;
            let mut artifact_budget = MAX_MODULE_ARTIFACTS;
            let mut cache: HashMap<String, CachedArtifactInfo> = HashMap::new();

            while ok {
                if modules.len() >= MAX_PROCESS_MODULES {
                    truncated = true;
                    break;
                }
                let name = utf16_nul_to_string(&me.sz_module);
                let path_str = utf16_nul_to_string(&me.sz_exe_path);
                let base_addr = Some(format!("0x{:x}", me.mod_base_addr as usize));
                let size_bytes = Some(u64::from(me.mod_base_size));

                let mut sha256 = None;
                let mut signature_status = None;
                let mut signer = None;
                let lower = path_str.to_ascii_lowercase();
                if !path_str.is_empty() && !lower.starts_with(&win_sys32) {
                    (sha256, signature_status, signer) =
                        inspect_cached_full(&path_str, &mut artifact_budget, &mut cache);
                }
                modules.push(ProcessModuleRecord {
                    name,
                    path: path_str,
                    base_addr,
                    size_bytes,
                    sha256,
                    signature_status,
                    signer,
                });
                ok = m32_next(snap, &mut me) != 0;
            }
            CloseHandle(snap);
            if truncated {
                gaps.push(format!(
                    "lista de módulos limitada ao orçamento de {MAX_PROCESS_MODULES} entradas"
                ));
            }
        }

        if let (Ok(open_proc), Ok(vq_ex)) = (
            resolve::<OpenProcessFn>(k32, c"OpenProcess"),
            resolve::<VirtualQueryExFn>(k32, c"VirtualQueryEx"),
        ) {
            let handle = open_proc(PROCESS_QUERY_INFORMATION, 0, pid);
            if handle.is_null() {
                let err = GetLastError();
                gaps.push(format!(
                    "regiões de memória indisponíveis (PROCESS_QUERY_INFORMATION código Win32 {err})"
                ));
            } else {
                let mut addr = 0usize;
                let mut unbacked = 0u32;
                let mut rwx = 0u32;
                let mut regions = 0usize;
                while regions < MAX_MEMORY_REGIONS {
                    let mut mbi: MemoryBasicInformation = std::mem::zeroed();
                    let read = vq_ex(
                        handle,
                        addr as *const core::ffi::c_void,
                        &mut mbi,
                        size_of::<MemoryBasicInformation>(),
                    );
                    if read == 0 || mbi.region_size == 0 {
                        break;
                    }
                    regions += 1;
                    let is_exec = matches!(
                        mbi.protect & 0xFF,
                        PAGE_EXECUTE
                            | PAGE_EXECUTE_READ
                            | PAGE_EXECUTE_READWRITE
                            | PAGE_EXECUTE_WRITECOPY
                    );
                    if mbi.state == MEM_COMMIT && is_exec {
                        if mbi.mem_type == MEM_PRIVATE {
                            unbacked = unbacked.saturating_add(1);
                        }
                        if matches!(
                            mbi.protect & 0xFF,
                            PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY
                        ) {
                            rwx = rwx.saturating_add(1);
                        }
                    }
                    let Some(next) = addr.checked_add(mbi.region_size) else {
                        break;
                    };
                    addr = next;
                }
                CloseHandle(handle);
                unbacked_exec = Some(unbacked);
                rwx_regions = Some(rwx);
                if regions >= MAX_MEMORY_REGIONS {
                    gaps.push(format!(
                        "varredura de regiões de memória limitada ao orçamento de {MAX_MEMORY_REGIONS} blocos"
                    ));
                }
            }
        }
    }

    (modules, unbacked_exec, rwx_regions, gaps)
}

#[cfg(not(windows))]
pub fn collect_process_modules_and_memory(
    _pid: u32,
) -> (
    Vec<ProcessModuleRecord>,
    Option<u32>,
    Option<u32>,
    Vec<String>,
) {
    (
        Vec::new(),
        None,
        None,
        vec!["inspeção de módulos e memória disponível apenas no Windows".into()],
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
