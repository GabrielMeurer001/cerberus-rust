//! Coletores somente leitura de persistência e postura de firewall no Windows (`S2`, `ADR-020`).
//! Lê Registro (`Run`/`RunOnce`/`Winlogon`/`IFEO`), `INetFwPolicy2`, Agendador de Tarefas e
//! assinaturas WMI (`root\subscription`) sem elevação nem dependências externas.

use std::collections::HashMap;
use std::path::Path;

use crate::domain::sentinel::{
    ProtectionState, ScheduledTaskRecord, StartupEntry, WmiSubscriptionRecord,
    parse_command_target, redact_command_line,
};
use crate::sentinel::process::inspect_file_artifact;

pub type ArtifactCache = HashMap<String, (Option<String>, Option<String>)>;

const MAX_REG_VALUES_PER_KEY: u32 = 256;
const MAX_IFEO_SUBKEYS: u32 = 2048;
const MAX_SCHEDULED_TASKS: usize = 512;
const MAX_TASK_DEPTH: usize = 8;
const MAX_WMI_ROWS: usize = 128;

/// Expande variáveis de ambiente comuns do Windows (`%SystemRoot%`, `%ProgramFiles%`, etc.)
/// para localizar executáveis em disco sem invocar shell.
pub fn expand_windows_env(raw: &str) -> String {
    let mut out = raw.trim().to_string();
    for var in [
        "SystemRoot",
        "WINDIR",
        "ProgramFiles",
        "ProgramFiles(x86)",
        "ProgramW6432",
        "LOCALAPPDATA",
        "APPDATA",
        "ProgramData",
        "USERPROFILE",
    ] {
        let needle = format!("%{}%", var.to_ascii_lowercase());
        if out.to_ascii_lowercase().contains(&needle)
            && let Ok(val) = std::env::var(var)
        {
            out = replace_ascii_case_insensitive(&out, &format!("%{var}%"), &val);
        }
    }
    out
}

fn replace_ascii_case_insensitive(haystack: &str, needle: &str, replacement: &str) -> String {
    let lower_h = haystack.to_ascii_lowercase();
    let lower_n = needle.to_ascii_lowercase();
    if lower_n.is_empty() {
        return haystack.to_string();
    }
    let mut result = String::with_capacity(haystack.len());
    let mut start = 0usize;
    while let Some(rel) = lower_h[start..].find(&lower_n) {
        let idx = start + rel;
        result.push_str(&haystack[start..idx]);
        result.push_str(replacement);
        start = idx + needle.len();
    }
    result.push_str(&haystack[start..]);
    result
}

pub fn inspect_cached_artifact(
    target_path: &str,
    cache: &mut ArtifactCache,
    budget: &mut usize,
) -> (Option<String>, Option<String>) {
    if target_path.is_empty() {
        return (None, None);
    }
    let expanded = expand_windows_env(target_path);
    let key = expanded.to_ascii_lowercase();
    if let Some(hit) = cache.get(&key) {
        return hit.clone();
    }
    if *budget == 0 {
        return (None, None);
    }
    let path = Path::new(&expanded);
    if !path.is_file() {
        cache.insert(key, (None, None));
        return (None, None);
    }
    *budget -= 1;
    let res = match inspect_file_artifact(path, 0) {
        Ok(art) => (art.sha256, art.signature_status),
        Err(_) => (None, None),
    };
    cache.insert(key, res.clone());
    res
}

#[cfg(windows)]
mod win_reg {
    use crate::sentinel::win_dyn::{load_dll, resolve, to_wide, utf16_nul_to_string};
    use core::ffi::c_void;

    pub type Hkey = *mut c_void;
    pub const HKCU: Hkey = 0x8000_0001u32 as i32 as isize as Hkey;
    pub const HKLM: Hkey = 0x8000_0002u32 as i32 as isize as Hkey;
    pub const KEY_READ: u32 = 0x20019;
    pub const REG_SZ: u32 = 1;
    pub const REG_EXPAND_SZ: u32 = 2;
    pub const ERROR_SUCCESS: i32 = 0;
    pub const ERROR_FILE_NOT_FOUND: i32 = 2;
    pub const ERROR_ACCESS_DENIED: i32 = 5;
    pub const ERROR_MORE_DATA: i32 = 234;
    pub const ERROR_NO_MORE_ITEMS: i32 = 259;

    pub type RegOpenKeyExWFn =
        unsafe extern "system" fn(Hkey, *const u16, u32, u32, *mut Hkey) -> i32;
    pub type RegEnumValueWFn = unsafe extern "system" fn(
        Hkey,
        u32,
        *mut u16,
        *mut u32,
        *mut u32,
        *mut u32,
        *mut u8,
        *mut u32,
    ) -> i32;
    pub type RegEnumKeyExWFn = unsafe extern "system" fn(
        Hkey,
        u32,
        *mut u16,
        *mut u32,
        *mut u32,
        *mut u16,
        *mut u32,
        *mut c_void,
    ) -> i32;
    pub type RegQueryValueExWFn =
        unsafe extern "system" fn(Hkey, *const u16, *mut u32, *mut u32, *mut u8, *mut u32) -> i32;
    pub type RegCloseKeyFn = unsafe extern "system" fn(Hkey) -> i32;

    pub struct RegApi {
        pub open: RegOpenKeyExWFn,
        pub enum_val: RegEnumValueWFn,
        pub enum_key: RegEnumKeyExWFn,
        pub query_val: RegQueryValueExWFn,
        pub close: RegCloseKeyFn,
    }

    impl RegApi {
        pub fn load() -> Result<Self, String> {
            unsafe {
                let adv = load_dll(&to_wide("advapi32.dll"))?;
                Ok(Self {
                    open: resolve(adv, c"RegOpenKeyExW")?,
                    enum_val: resolve(adv, c"RegEnumValueW")?,
                    enum_key: resolve(adv, c"RegEnumKeyExW")?,
                    query_val: resolve(adv, c"RegQueryValueExW")?,
                    close: resolve(adv, c"RegCloseKey")?,
                })
            }
        }
    }

    pub struct OpenedKey {
        handle: Hkey,
        close: RegCloseKeyFn,
    }

    impl Drop for OpenedKey {
        fn drop(&mut self) {
            if !self.handle.is_null() {
                unsafe { (self.close)(self.handle) };
            }
        }
    }

    pub fn open_key(api: &RegApi, root: Hkey, subkey: &str) -> Result<Option<OpenedKey>, String> {
        let wide = to_wide(subkey);
        let mut h: Hkey = std::ptr::null_mut();
        let status = unsafe { (api.open)(root, wide.as_ptr(), 0, KEY_READ, &mut h) };
        match status {
            ERROR_SUCCESS => Ok(Some(OpenedKey {
                handle: h,
                close: api.close,
            })),
            ERROR_FILE_NOT_FOUND => Ok(None),
            ERROR_ACCESS_DENIED => Err(format!("acesso negado ao abrir registro {subkey}")),
            other => Err(format!("erro Win32 {other} ao abrir registro {subkey}")),
        }
    }

    pub fn decode_reg_string(bytes: &[u8]) -> String {
        let (pairs, _) = bytes.as_chunks::<2>();
        let words: Vec<u16> = pairs.iter().copied().map(u16::from_le_bytes).collect();
        utf16_nul_to_string(&words)
    }

    pub fn query_string_value(api: &RegApi, key: &OpenedKey, name: &str) -> Option<String> {
        let wide = to_wide(name);
        let mut reg_type = 0u32;
        let mut buf_bytes = 2048u32;
        let mut buf = vec![0u8; buf_bytes as usize];
        let status = unsafe {
            (api.query_val)(
                key.handle,
                wide.as_ptr(),
                std::ptr::null_mut(),
                &mut reg_type,
                buf.as_mut_ptr(),
                &mut buf_bytes,
            )
        };
        if status == ERROR_MORE_DATA && buf_bytes <= 16_384 {
            buf.resize(buf_bytes as usize, 0);
            let status2 = unsafe {
                (api.query_val)(
                    key.handle,
                    wide.as_ptr(),
                    std::ptr::null_mut(),
                    &mut reg_type,
                    buf.as_mut_ptr(),
                    &mut buf_bytes,
                )
            };
            if status2 != ERROR_SUCCESS {
                return None;
            }
        } else if status != ERROR_SUCCESS {
            return None;
        }
        if reg_type != REG_SZ && reg_type != REG_EXPAND_SZ {
            return None;
        }
        let len = (buf_bytes as usize).min(buf.len());
        Some(decode_reg_string(&buf[..len]))
    }

    pub fn enum_string_values(
        api: &RegApi,
        key: &OpenedKey,
        limit: u32,
    ) -> (Vec<(String, String)>, bool) {
        let mut values = Vec::new();
        let mut truncated = false;
        for idx in 0..limit {
            let mut name_buf = [0u16; 512];
            let mut name_len = name_buf.len() as u32;
            let mut reg_type = 0u32;
            let mut data_buf = vec![0u8; 4096];
            let mut data_len = data_buf.len() as u32;
            let status = unsafe {
                (api.enum_val)(
                    key.handle,
                    idx,
                    name_buf.as_mut_ptr(),
                    &mut name_len,
                    std::ptr::null_mut(),
                    &mut reg_type,
                    data_buf.as_mut_ptr(),
                    &mut data_len,
                )
            };
            if status == ERROR_NO_MORE_ITEMS {
                break;
            }
            if status != ERROR_SUCCESS {
                continue;
            }
            if reg_type != REG_SZ && reg_type != REG_EXPAND_SZ {
                continue;
            }
            let val_name = String::from_utf16_lossy(&name_buf[..(name_len as usize).min(512)]);
            let val_data = decode_reg_string(&data_buf[..(data_len as usize).min(data_buf.len())]);
            if !val_data.trim().is_empty() {
                values.push((val_name, val_data));
            }
            if idx + 1 == limit {
                truncated = true;
            }
        }
        (values, truncated)
    }

    pub fn enum_subkeys(api: &RegApi, key: &OpenedKey, limit: u32) -> (Vec<String>, bool) {
        let mut names = Vec::new();
        let mut truncated = false;
        for idx in 0..limit {
            let mut name_buf = [0u16; 256];
            let mut name_len = name_buf.len() as u32;
            let status = unsafe {
                (api.enum_key)(
                    key.handle,
                    idx,
                    name_buf.as_mut_ptr(),
                    &mut name_len,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            };
            if status == ERROR_NO_MORE_ITEMS {
                break;
            }
            if status == ERROR_SUCCESS {
                let name = String::from_utf16_lossy(&name_buf[..(name_len as usize).min(256)]);
                names.push(name);
            }
            if idx + 1 == limit {
                truncated = true;
            }
        }
        (names, truncated)
    }
}

#[cfg(windows)]
pub fn collect_registry_startup(
    cache: &mut ArtifactCache,
    budget: &mut usize,
) -> (Vec<StartupEntry>, Vec<String>) {
    use win_reg::{
        HKCU, HKLM, RegApi, enum_string_values, enum_subkeys, open_key, query_string_value,
    };

    let mut entries = Vec::new();
    let mut gaps = Vec::new();
    let Ok(api) = RegApi::load() else {
        gaps.push("advapi32.dll indisponível para leitura do Registro".into());
        return (entries, gaps);
    };

    let run_keys = [
        (
            "reg:HKCU\\Run",
            HKCU,
            "Software\\Microsoft\\Windows\\CurrentVersion\\Run",
        ),
        (
            "reg:HKCU\\RunOnce",
            HKCU,
            "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
        ),
        (
            "reg:HKLM\\Run",
            HKLM,
            "Software\\Microsoft\\Windows\\CurrentVersion\\Run",
        ),
        (
            "reg:HKLM\\RunOnce",
            HKLM,
            "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
        ),
        (
            "reg:HKLM\\WOW6432Node\\Run",
            HKLM,
            "Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run",
        ),
        (
            "reg:HKLM\\WOW6432Node\\RunOnce",
            HKLM,
            "Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
        ),
    ];

    let mut push_command = |location: &str, name: String, raw_cmd: &str| {
        let (target_raw, arguments_redacted) = parse_command_target(raw_cmd);
        let target_path = expand_windows_env(&target_raw);
        let (sha256, signature_status) = inspect_cached_artifact(&target_path, cache, budget);
        entries.push(StartupEntry {
            location: location.to_string(),
            name,
            target_path,
            arguments_redacted,
            sha256,
            signature_status,
        });
    };

    for (location, root, subkey) in run_keys {
        match open_key(&api, root, subkey) {
            Ok(Some(key)) => {
                let (vals, truncated) = enum_string_values(&api, &key, MAX_REG_VALUES_PER_KEY);
                if truncated {
                    gaps.push(format!(
                        "{location}: leitura limitada a {MAX_REG_VALUES_PER_KEY} entradas"
                    ));
                }
                for (name, raw_cmd) in vals {
                    push_command(location, name, &raw_cmd);
                }
            }
            Ok(None) => {}
            Err(e) => gaps.push(format!("{location}: {e}")),
        }
    }

    // Winlogon (Shell / Userinit)
    match open_key(
        &api,
        HKLM,
        "Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon",
    ) {
        Ok(Some(key)) => {
            for value_name in ["Shell", "Userinit"] {
                if let Some(raw) = query_string_value(&api, &key, value_name) {
                    for part in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                        push_command("reg:HKLM\\Winlogon", value_name.to_string(), part);
                    }
                }
            }
        }
        Ok(None) => {}
        Err(e) => gaps.push(format!("reg:HKLM\\Winlogon: {e}")),
    }

    // Image File Execution Options (IFEO Debugger hijack)
    let ifeo_base = "Software\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options";
    match open_key(&api, HKLM, ifeo_base) {
        Ok(Some(key)) => {
            let (subkeys, truncated) = enum_subkeys(&api, &key, MAX_IFEO_SUBKEYS);
            if truncated {
                gaps.push(format!(
                    "reg:HKLM\\IFEO: varredura limitada a {MAX_IFEO_SUBKEYS} subchaves"
                ));
            }
            for sub in subkeys {
                let full_sub = format!("{ifeo_base}\\{sub}");
                if let Ok(Some(sub_key)) = open_key(&api, HKLM, &full_sub)
                    && let Some(dbg) = query_string_value(&api, &sub_key, "Debugger")
                    && !dbg.trim().is_empty()
                {
                    push_command("reg:HKLM\\IFEO\\Debugger", sub, &dbg);
                }
            }
        }
        Ok(None) => {}
        Err(e) => gaps.push(format!("reg:HKLM\\IFEO: {e}")),
    }

    (entries, gaps)
}

#[cfg(not(windows))]
pub fn collect_registry_startup(
    _cache: &mut ArtifactCache,
    _budget: &mut usize,
) -> (Vec<StartupEntry>, Vec<String>) {
    (Vec::new(), Vec::new())
}

/// Consulta os perfis efetivos do Firewall do Windows (`Domain`, `Private`, `Public`) via COM
/// `HNetCfg.FwPolicy2` (`INetFwPolicy2`, `netfw.h`). Nunca infere estado pelo serviço `mpssvc`.
#[cfg(windows)]
pub fn query_firewall_profiles() -> (
    (ProtectionState, ProtectionState, ProtectionState),
    Vec<String>,
) {
    use crate::sentinel::win_dyn::{Guid, OleApi};
    use core::ffi::c_void;

    const CLSID_NET_FW_POLICY2: Guid = Guid::new(
        0xE2B3_C97F,
        0x6AE1,
        0x41AC,
        [0x81, 0x7A, 0xF6, 0xF9, 0x21, 0x66, 0xD7, 0xDD],
    );
    const IID_INET_FW_POLICY2: Guid = Guid::new(
        0x9832_5047,
        0xC671,
        0x4174,
        [0x8D, 0x81, 0xDE, 0xFC, 0xD3, 0xF0, 0x31, 0x86],
    );
    const PROFILE_DOMAIN: i32 = 1;
    const PROFILE_PRIVATE: i32 = 2;
    const PROFILE_PUBLIC: i32 = 4;

    let unknown = (
        ProtectionState::Unknown,
        ProtectionState::Unknown,
        ProtectionState::Unknown,
    );
    let mut gaps = Vec::new();
    let Ok(ole) = OleApi::load() else {
        gaps.push("ole32/oleaut32 indisponíveis para consultar perfis de firewall".into());
        return (unknown, gaps);
    };
    let Ok(_guard) = ole.init_thread() else {
        gaps.push("CoInitializeEx falhou ao consultar perfis de firewall".into());
        return (unknown, gaps);
    };
    let policy = match ole.create_instance(&CLSID_NET_FW_POLICY2, &IID_INET_FW_POLICY2) {
        Ok(p) => p,
        Err(hr) => {
            gaps.push(format!(
                "INetFwPolicy2 indisponível para perfis de firewall (HRESULT 0x{hr:08X})"
            ));
            return (
                (
                    ProtectionState::Unavailable,
                    ProtectionState::Unavailable,
                    ProtectionState::Unavailable,
                ),
                gaps,
            );
        }
    };

    type GetFwEnabledFn = unsafe extern "system" fn(*mut c_void, i32, *mut i16) -> i32;
    let query_one = |profile: i32, label: &str, gaps: &mut Vec<String>| -> ProtectionState {
        let mut enabled: i16 = 0;
        // SAFETY: slot 8 de `INetFwPolicy2Vtbl` (`netfw.h`) é `get_FirewallEnabled`.
        let hr = unsafe {
            let f: GetFwEnabledFn = std::mem::transmute(policy.slot(8));
            f(policy.as_raw(), profile, &mut enabled)
        };
        if hr < 0 {
            gaps.push(format!(
                "perfil de firewall {label} retornou HRESULT 0x{hr:08X}"
            ));
            ProtectionState::Unknown
        } else if enabled != 0 {
            ProtectionState::Active
        } else {
            ProtectionState::Disabled
        }
    };

    let d = query_one(PROFILE_DOMAIN, "Domínio", &mut gaps);
    let p = query_one(PROFILE_PRIVATE, "Privado", &mut gaps);
    let pub_state = query_one(PROFILE_PUBLIC, "Público", &mut gaps);
    ((d, p, pub_state), gaps)
}

#[cfg(not(windows))]
pub fn query_firewall_profiles() -> (
    (ProtectionState, ProtectionState, ProtectionState),
    Vec<String>,
) {
    (
        (
            ProtectionState::Unavailable,
            ProtectionState::Unavailable,
            ProtectionState::Unavailable,
        ),
        vec!["consulta de perfis de firewall disponível apenas no Windows".into()],
    )
}

/// Enumera tarefas agendadas via COM `Schedule.Service` (`ITaskService`, `taskschd.h`).
#[cfg(windows)]
#[allow(clippy::too_many_lines)]
pub fn collect_scheduled_tasks(
    cache: &mut ArtifactCache,
    budget: &mut usize,
) -> (Vec<ScheduledTaskRecord>, Vec<String>) {
    use crate::sentinel::win_dyn::{BStr, ComPtr, Guid, OleApi, Variant};
    use core::ffi::c_void;

    const CLSID_TASK_SCHEDULER: Guid = Guid::new(
        0x0F87_369F,
        0xA4E5,
        0x4CFC,
        [0xBD, 0x3E, 0x73, 0xE6, 0x15, 0x45, 0x72, 0xDD],
    );
    const IID_ITASK_SERVICE: Guid = Guid::new(
        0x2FAB_A4C7,
        0x4DA9,
        0x4013,
        [0x96, 0x97, 0x20, 0xCC, 0x3F, 0xD4, 0x0F, 0x85],
    );
    const IID_IEXEC_ACTION: Guid = Guid::new(
        0x4C3D_624D,
        0xFD6B,
        0x49A3,
        [0xB9, 0xB7, 0x09, 0xCB, 0x3C, 0xD3, 0xF0, 0x47],
    );

    let mut tasks = Vec::new();
    let mut gaps = Vec::new();
    let Ok(ole) = OleApi::load() else {
        gaps.push("ole32/oleaut32 indisponíveis para Agendador de Tarefas".into());
        return (tasks, gaps);
    };
    let Ok(_guard) = ole.init_thread() else {
        gaps.push("CoInitializeEx falhou para Agendador de Tarefas".into());
        return (tasks, gaps);
    };
    let svc = match ole.create_instance(&CLSID_TASK_SCHEDULER, &IID_ITASK_SERVICE) {
        Ok(s) => s,
        Err(hr) => {
            gaps.push(format!("ITaskService indisponível (HRESULT 0x{hr:08X})"));
            return (tasks, gaps);
        }
    };

    type ConnectFn =
        unsafe extern "system" fn(*mut c_void, Variant, Variant, Variant, Variant) -> i32;
    type GetFolderFn = unsafe extern "system" fn(*mut c_void, *mut u16, *mut *mut c_void) -> i32;
    type GetCollFn = unsafe extern "system" fn(*mut c_void, i32, *mut *mut c_void) -> i32;
    type GetCountFn = unsafe extern "system" fn(*mut c_void, *mut i32) -> i32;
    type GetItemVarFn = unsafe extern "system" fn(*mut c_void, Variant, *mut *mut c_void) -> i32;
    type GetItemI32Fn = unsafe extern "system" fn(*mut c_void, i32, *mut *mut c_void) -> i32;
    type GetBstrFn = unsafe extern "system" fn(*mut c_void, *mut *mut u16) -> i32;
    type GetI32Fn = unsafe extern "system" fn(*mut c_void, *mut i32) -> i32;
    type GetBoolFn = unsafe extern "system" fn(*mut c_void, *mut i16) -> i32;
    type GetPtrFn = unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> i32;

    let hr_conn = unsafe {
        let f: ConnectFn = std::mem::transmute(svc.slot(10));
        f(
            svc.as_raw(),
            Variant::default(),
            Variant::default(),
            Variant::default(),
            Variant::default(),
        )
    };
    if hr_conn < 0 {
        gaps.push(format!(
            "ITaskService::Connect falhou (HRESULT 0x{hr_conn:08X})"
        ));
        return (tasks, gaps);
    }

    let Ok(root_bstr) = BStr::from_str(&ole, "\\") else {
        return (tasks, gaps);
    };
    let mut root_raw = std::ptr::null_mut();
    let hr_root = unsafe {
        let f: GetFolderFn = std::mem::transmute(svc.slot(7));
        f(svc.as_raw(), root_bstr.as_ptr(), &mut root_raw)
    };
    let Some(root_folder) = (unsafe { ComPtr::from_raw(root_raw) }) else {
        gaps.push(format!(
            "ITaskService::GetFolder(\\) falhou (HRESULT 0x{hr_root:08X})"
        ));
        return (tasks, gaps);
    };
    if hr_root < 0 {
        gaps.push(format!(
            "ITaskService::GetFolder(\\) falhou (HRESULT 0x{hr_root:08X})"
        ));
        return (tasks, gaps);
    }

    let read_bstr = |obj: &ComPtr, slot: usize| -> Option<String> {
        let mut raw = std::ptr::null_mut();
        let hr = unsafe {
            let f: GetBstrFn = std::mem::transmute(obj.slot(slot));
            f(obj.as_raw(), &mut raw)
        };
        if hr < 0 {
            return None;
        }
        unsafe { BStr::from_raw(&ole, raw) }.map(|b| b.to_string_lossy())
    };

    let mut stack: Vec<(ComPtr, usize)> = vec![(root_folder, 0)];
    let mut truncated = false;

    while let Some((folder, depth)) = stack.pop() {
        if tasks.len() >= MAX_SCHEDULED_TASKS {
            truncated = true;
            break;
        }
        let mut tasks_raw = std::ptr::null_mut();
        let hr_tasks = unsafe {
            let f: GetCollFn = std::mem::transmute(folder.slot(14));
            f(folder.as_raw(), 1, &mut tasks_raw) // TASK_ENUM_HIDDEN = 1
        };
        if hr_tasks >= 0
            && let Some(coll) = (unsafe { ComPtr::from_raw(tasks_raw) })
        {
            let mut count = 0i32;
            let hr_cnt = unsafe {
                let f: GetCountFn = std::mem::transmute(coll.slot(7));
                f(coll.as_raw(), &mut count)
            };
            if hr_cnt >= 0 && count > 0 {
                for idx in 1..=count {
                    if tasks.len() >= MAX_SCHEDULED_TASKS {
                        truncated = true;
                        break;
                    }
                    let mut task_raw = std::ptr::null_mut();
                    let hr_item = unsafe {
                        let f: GetItemVarFn = std::mem::transmute(coll.slot(8));
                        f(coll.as_raw(), Variant::i4(idx), &mut task_raw)
                    };
                    if hr_item < 0 {
                        continue;
                    }
                    let Some(task) = (unsafe { ComPtr::from_raw(task_raw) }) else {
                        continue;
                    };
                    let name = read_bstr(&task, 7).unwrap_or_default();
                    let path = read_bstr(&task, 8).unwrap_or_default();
                    let mut state_num = 0i32;
                    let _ = unsafe {
                        let f: GetI32Fn = std::mem::transmute(task.slot(9));
                        f(task.as_raw(), &mut state_num)
                    };
                    let state = match state_num {
                        1 => "disabled",
                        2 => "queued",
                        3 => "ready",
                        4 => "running",
                        _ => "unknown",
                    }
                    .to_string();
                    let mut enabled_bool = 0i16;
                    let _ = unsafe {
                        let f: GetBoolFn = std::mem::transmute(task.slot(10));
                        f(task.as_raw(), &mut enabled_bool)
                    };
                    let enabled = enabled_bool != 0;

                    let mut hidden = false;
                    let mut author = None;
                    let mut action_path = None;
                    let mut arguments_redacted = None;
                    let mut sha256 = None;
                    let mut signature_status = None;

                    let mut def_raw = std::ptr::null_mut();
                    let hr_def = unsafe {
                        let f: GetPtrFn = std::mem::transmute(task.slot(19));
                        f(task.as_raw(), &mut def_raw)
                    };
                    if hr_def >= 0
                        && let Some(def) = (unsafe { ComPtr::from_raw(def_raw) })
                    {
                        let mut reg_raw = std::ptr::null_mut();
                        let hr_reg = unsafe {
                            let f: GetPtrFn = std::mem::transmute(def.slot(7));
                            f(def.as_raw(), &mut reg_raw)
                        };
                        if hr_reg >= 0
                            && let Some(reg_info) = (unsafe { ComPtr::from_raw(reg_raw) })
                        {
                            author = read_bstr(&reg_info, 9).filter(|s| !s.trim().is_empty());
                        }
                        let mut set_raw = std::ptr::null_mut();
                        let hr_set = unsafe {
                            let f: GetPtrFn = std::mem::transmute(def.slot(11));
                            f(def.as_raw(), &mut set_raw)
                        };
                        if hr_set >= 0
                            && let Some(settings) = (unsafe { ComPtr::from_raw(set_raw) })
                        {
                            let mut h_bool = 0i16;
                            if unsafe {
                                let f: GetBoolFn = std::mem::transmute(settings.slot(37));
                                f(settings.as_raw(), &mut h_bool)
                            } >= 0
                            {
                                hidden = h_bool != 0;
                            }
                        }
                        let mut acts_raw = std::ptr::null_mut();
                        let hr_acts = unsafe {
                            let f: GetPtrFn = std::mem::transmute(def.slot(17));
                            f(def.as_raw(), &mut acts_raw)
                        };
                        if hr_acts >= 0
                            && let Some(acts) = (unsafe { ComPtr::from_raw(acts_raw) })
                        {
                            let mut act_count = 0i32;
                            if unsafe {
                                let f: GetCountFn = std::mem::transmute(acts.slot(7));
                                f(acts.as_raw(), &mut act_count)
                            } >= 0
                            {
                                for a_idx in 1..=act_count.min(4) {
                                    let mut act_raw = std::ptr::null_mut();
                                    if unsafe {
                                        let f: GetItemI32Fn = std::mem::transmute(acts.slot(8));
                                        f(acts.as_raw(), a_idx, &mut act_raw)
                                    } < 0
                                    {
                                        continue;
                                    }
                                    let Some(act) = (unsafe { ComPtr::from_raw(act_raw) }) else {
                                        continue;
                                    };
                                    let mut act_type = 0i32;
                                    let _ = unsafe {
                                        let f: GetI32Fn = std::mem::transmute(act.slot(9));
                                        f(act.as_raw(), &mut act_type)
                                    };
                                    if act_type == 0
                                        && let Ok(exec_act) = act.query_interface(&IID_IEXEC_ACTION)
                                    {
                                        let raw_path = read_bstr(&exec_act, 10).unwrap_or_default();
                                        let expanded = expand_windows_env(&raw_path);
                                        let (parsed_target, parsed_args) =
                                            parse_command_target(&expanded);
                                        let extra_args = read_bstr(&exec_act, 12)
                                            .map(|a| redact_command_line(&a))
                                            .filter(|a| !a.is_empty());
                                        arguments_redacted = extra_args.or(parsed_args);
                                        if !parsed_target.is_empty() {
                                            let (h, s) = inspect_cached_artifact(
                                                &parsed_target,
                                                cache,
                                                budget,
                                            );
                                            sha256 = h;
                                            signature_status = s;
                                            action_path = Some(parsed_target);
                                        }
                                        break;
                                    }
                                }
                            }
                        }
                    }

                    tasks.push(ScheduledTaskRecord {
                        path,
                        name,
                        enabled,
                        state,
                        hidden,
                        action_path,
                        arguments_redacted,
                        author,
                        sha256,
                        signature_status,
                    });
                }
            }
        }

        if depth < MAX_TASK_DEPTH && !truncated {
            let mut folders_raw = std::ptr::null_mut();
            let hr_f = unsafe {
                let f: GetCollFn = std::mem::transmute(folder.slot(10));
                f(folder.as_raw(), 0, &mut folders_raw)
            };
            if hr_f >= 0
                && let Some(sub_coll) = (unsafe { ComPtr::from_raw(folders_raw) })
            {
                let mut f_count = 0i32;
                if unsafe {
                    let f: GetCountFn = std::mem::transmute(sub_coll.slot(7));
                    f(sub_coll.as_raw(), &mut f_count)
                } >= 0
                {
                    for f_idx in 1..=f_count {
                        let mut sub_raw = std::ptr::null_mut();
                        if unsafe {
                            let f: GetItemVarFn = std::mem::transmute(sub_coll.slot(8));
                            f(sub_coll.as_raw(), Variant::i4(f_idx), &mut sub_raw)
                        } >= 0
                            && let Some(sub_folder) = (unsafe { ComPtr::from_raw(sub_raw) })
                        {
                            stack.push((sub_folder, depth + 1));
                        }
                    }
                }
            }
        }
    }

    if truncated {
        gaps.push(format!(
            "tarefas agendadas limitadas ao orçamento de {MAX_SCHEDULED_TASKS} entradas"
        ));
    }
    tasks.sort_by(|a, b| a.path.cmp(&b.path));
    (tasks, gaps)
}

#[cfg(not(windows))]
pub fn collect_scheduled_tasks(
    _cache: &mut ArtifactCache,
    _budget: &mut usize,
) -> (Vec<ScheduledTaskRecord>, Vec<String>) {
    (Vec::new(), Vec::new())
}

/// Consulta assinaturas persistentes WMI em `root\subscription` (`__EventFilter`,
/// `__EventConsumer` e `__FilterToConsumerBinding`) via COM `IWbemLocator`.
#[cfg(windows)]
#[allow(clippy::too_many_lines)]
pub fn collect_wmi_subscriptions() -> (Vec<WmiSubscriptionRecord>, Vec<String>) {
    use crate::sentinel::win_dyn::{BStr, ComPtr, Guid, OleApi, Variant, VariantGuard, to_wide};
    use core::ffi::c_void;

    const CLSID_WBEM_LOCATOR: Guid = Guid::new(
        0x4590_F811,
        0x1D3A,
        0x11D0,
        [0x89, 0x1F, 0x00, 0xAA, 0x00, 0x4B, 0x2E, 0x24],
    );
    const IID_IWBEM_LOCATOR: Guid = Guid::new(
        0xDC12_A687,
        0x737F,
        0x11CF,
        [0x88, 0x4D, 0x00, 0xAA, 0x00, 0x4B, 0x2E, 0x24],
    );
    const WBEM_FLAG_FORWARD_ONLY: i32 = 0x20;
    const WBEM_FLAG_RETURN_IMMEDIATELY: i32 = 0x10;
    const WBEM_INFINITE: i32 = -1;

    let mut subs = Vec::new();
    let mut gaps = Vec::new();
    let Ok(ole) = OleApi::load() else {
        gaps.push("ole32/oleaut32 indisponíveis para consulta WMI".into());
        return (subs, gaps);
    };
    let Ok(_guard) = ole.init_thread() else {
        gaps.push("CoInitializeEx falhou para consulta WMI".into());
        return (subs, gaps);
    };
    let locator = match ole.create_instance(&CLSID_WBEM_LOCATOR, &IID_IWBEM_LOCATOR) {
        Ok(l) => l,
        Err(hr) => {
            gaps.push(format!("IWbemLocator indisponível (HRESULT 0x{hr:08X})"));
            return (subs, gaps);
        }
    };

    type ConnectServerFn = unsafe extern "system" fn(
        *mut c_void,
        *mut u16,
        *mut u16,
        *mut u16,
        *mut u16,
        i32,
        *mut u16,
        *mut c_void,
        *mut *mut c_void,
    ) -> i32;
    type ExecQueryFn = unsafe extern "system" fn(
        *mut c_void,
        *mut u16,
        *mut u16,
        i32,
        *mut c_void,
        *mut *mut c_void,
    ) -> i32;
    type EnumNextFn =
        unsafe extern "system" fn(*mut c_void, i32, u32, *mut *mut c_void, *mut u32) -> i32;
    type ObjGetFn = unsafe extern "system" fn(
        *mut c_void,
        *const u16,
        i32,
        *mut Variant,
        *mut i32,
        *mut i32,
    ) -> i32;

    let Ok(ns_bstr) = BStr::from_str(&ole, "root\\subscription") else {
        return (subs, gaps);
    };
    let mut svc_raw = std::ptr::null_mut();
    let hr_conn = unsafe {
        let f: ConnectServerFn = std::mem::transmute(locator.slot(3));
        f(
            locator.as_raw(),
            ns_bstr.as_ptr(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut svc_raw,
        )
    };
    let Some(svc) = (unsafe { ComPtr::from_raw(svc_raw) }) else {
        gaps.push(format!(
            "WMI root\\subscription indisponível (HRESULT 0x{hr_conn:08X})"
        ));
        return (subs, gaps);
    };
    if hr_conn < 0 {
        gaps.push(format!(
            "WMI root\\subscription indisponível (HRESULT 0x{hr_conn:08X})"
        ));
        return (subs, gaps);
    }
    let _ = ole.set_wbem_proxy_blanket(&svc);

    let get_prop = |obj: &ComPtr, prop: &str| -> Option<String> {
        let wide = to_wide(prop);
        let mut var = VariantGuard::new(&ole);
        let hr = unsafe {
            let f: ObjGetFn = std::mem::transmute(obj.slot(4));
            f(
                obj.as_raw(),
                wide.as_ptr(),
                0,
                &mut var.raw,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if hr < 0 {
            return None;
        }
        ole.variant_to_bstr(&var.raw)
    };

    let Ok(wql) = BStr::from_str(&ole, "WQL") else {
        return (subs, gaps);
    };
    let run_query = |query_text: &str, gaps: &mut Vec<String>| -> Vec<ComPtr> {
        let mut rows = Vec::new();
        let Ok(q_bstr) = BStr::from_str(&ole, query_text) else {
            return rows;
        };
        let mut enum_raw = std::ptr::null_mut();
        let hr = unsafe {
            let f: ExecQueryFn = std::mem::transmute(svc.slot(20));
            f(
                svc.as_raw(),
                wql.as_ptr(),
                q_bstr.as_ptr(),
                WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
                std::ptr::null_mut(),
                &mut enum_raw,
            )
        };
        if hr < 0 {
            gaps.push(format!("WMI ExecQuery falhou (HRESULT 0x{hr:08X})"));
            return rows;
        }
        let Some(enumerator) = (unsafe { ComPtr::from_raw(enum_raw) }) else {
            return rows;
        };
        while rows.len() < MAX_WMI_ROWS {
            let mut obj_raw = std::ptr::null_mut();
            let mut returned = 0u32;
            let hr_n = unsafe {
                let f: EnumNextFn = std::mem::transmute(enumerator.slot(4));
                f(
                    enumerator.as_raw(),
                    WBEM_INFINITE,
                    1,
                    &mut obj_raw,
                    &mut returned,
                )
            };
            if hr_n != 0 || returned == 0 {
                break;
            }
            if let Some(obj) = unsafe { ComPtr::from_raw(obj_raw) } {
                rows.push(obj);
            }
        }
        rows
    };

    let strip_wmi_ns = |s: &str| -> String {
        let lower = s.to_ascii_lowercase();
        lower
            .rsplit_once(':')
            .map(|(_, tail)| tail.to_string())
            .unwrap_or(lower)
    };
    let mut filters: HashMap<String, (String, Option<String>)> = HashMap::new();
    for obj in run_query(
        "SELECT Name, Query, __RELPATH FROM __EventFilter",
        &mut gaps,
    ) {
        let name = get_prop(&obj, "Name").unwrap_or_default();
        let query = get_prop(&obj, "Query").map(|q| redact_command_line(&q));
        let rel = get_prop(&obj, "__RELPATH").unwrap_or_else(|| name.clone());
        filters.insert(strip_wmi_ns(&rel), (name.clone(), query.clone()));
        filters
            .entry(name.to_ascii_lowercase())
            .or_insert((name, query));
    }

    let mut consumers: HashMap<String, (String, String, Option<String>)> = HashMap::new();
    let mut consumer_rels: Vec<(String, String, String, Option<String>)> = Vec::new();
    for obj in run_query("SELECT * FROM __EventConsumer", &mut gaps) {
        let name = get_prop(&obj, "Name").unwrap_or_default();
        let kind = get_prop(&obj, "__CLASS").unwrap_or_else(|| "EventConsumer".into());
        let rel = get_prop(&obj, "__RELPATH").unwrap_or_else(|| name.clone());
        let target = get_prop(&obj, "CommandLineTemplate")
            .or_else(|| get_prop(&obj, "ExecutablePath"))
            .or_else(|| get_prop(&obj, "ScriptText"))
            .or_else(|| get_prop(&obj, "ScriptFileName"))
            .or_else(|| get_prop(&obj, "Category"))
            .map(|t| redact_command_line(&t));
        let rel_key = strip_wmi_ns(&rel);
        consumer_rels.push((rel_key.clone(), name.clone(), kind.clone(), target.clone()));
        consumers.insert(rel_key, (name.clone(), kind.clone(), target.clone()));
        consumers
            .entry(name.to_ascii_lowercase())
            .or_insert((name, kind, target));
    }

    let bindings = run_query(
        "SELECT Filter, Consumer FROM __FilterToConsumerBinding",
        &mut gaps,
    );
    let mut matched_consumers = std::collections::HashSet::new();

    for b in bindings {
        let f_ref = get_prop(&b, "Filter").unwrap_or_default();
        let c_ref = get_prop(&b, "Consumer").unwrap_or_default();
        let f_key = strip_wmi_ns(&f_ref);
        let c_key = strip_wmi_ns(&c_ref);
        matched_consumers.insert(c_key.clone());
        let (filter_name, query_redacted) = filters
            .get(&f_key)
            .cloned()
            .unwrap_or_else(|| (f_ref.clone(), None));
        let (consumer_name, consumer_kind, target_redacted) = consumers
            .get(&c_key)
            .cloned()
            .unwrap_or_else(|| (c_ref.clone(), "UnknownConsumer".into(), None));
        subs.push(WmiSubscriptionRecord {
            filter_name,
            query_redacted,
            consumer_name,
            consumer_kind,
            target_redacted,
            binding_present: true,
        });
    }

    // Consumidores orfãos ainda importam como rastro de persistência configurada.
    for (rel_key, consumer_name, consumer_kind, target_redacted) in consumer_rels {
        if !matched_consumers.contains(&rel_key) {
            subs.push(WmiSubscriptionRecord {
                filter_name: "(sem binding ativo)".into(),
                query_redacted: None,
                consumer_name,
                consumer_kind,
                target_redacted,
                binding_present: false,
            });
        }
    }

    subs.sort_by(|a, b| {
        a.filter_name
            .cmp(&b.filter_name)
            .then_with(|| a.consumer_name.cmp(&b.consumer_name))
    });
    (subs, gaps)
}

#[cfg(not(windows))]
pub fn collect_wmi_subscriptions() -> (Vec<WmiSubscriptionRecord>, Vec<String>) {
    (Vec::new(), Vec::new())
}
