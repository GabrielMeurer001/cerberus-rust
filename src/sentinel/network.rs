//! Coleta de tabelas TCP/UDP IPv4 e IPv6 por processo via IP Helper (`GetExtendedTcpTable` e
//! `GetExtendedUdpTable`, S1, ADR-020).
//! Carrega `iphlpapi.dll` sob demanda no processo host para não adicionar `iphlpapi.dll` à tabela
//! estática de imports PE do `cerberus.exe`, preservando o carregamento do `cerberus worker` em LPAC (ADR-009).

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::domain::contract::{StageRecord, StageStatus};
use crate::domain::sentinel::{DnsCacheEntry, NetworkFlow, TransportProtocol};

/// Limite máximo de buffer por tabela de rede (8 MiB).
const MAX_NET_TABLE_BYTES: u32 = 8 * 1024 * 1024;
const MAX_DNS_CACHE_ENTRIES: usize = 512;

pub fn tcp_state_name(state: u32) -> &'static str {
    match state {
        1 => "closed",
        2 => "listen",
        3 => "syn_sent",
        4 => "syn_rcvd",
        5 => "established",
        6 => "fin_wait1",
        7 => "fin_wait2",
        8 => "close_wait",
        9 => "closing",
        10 => "last_ack",
        11 => "time_wait",
        12 => "delete_tcb",
        _ => "unknown",
    }
}

pub fn decode_win32_port(raw_port_dword: u32) -> u16 {
    u16::from_be((raw_port_dword & 0xFFFF) as u16)
}

#[cfg(windows)]
mod win_iphelper {
    use core::ffi::c_void;

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct MibTcpRowOwnerPid {
        pub dw_state: u32,
        pub dw_local_addr: u32,
        pub dw_local_port: u32,
        pub dw_remote_addr: u32,
        pub dw_remote_port: u32,
        pub dw_owning_pid: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct MibTcp6RowOwnerPid {
        pub uc_local_addr: [u8; 16],
        pub dw_local_scope_id: u32,
        pub dw_local_port: u32,
        pub uc_remote_addr: [u8; 16],
        pub dw_remote_scope_id: u32,
        pub dw_remote_port: u32,
        pub dw_state: u32,
        pub dw_owning_pid: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct MibUdpRowOwnerPid {
        pub dw_local_addr: u32,
        pub dw_local_port: u32,
        pub dw_owning_pid: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct MibUdp6RowOwnerPid {
        pub uc_local_addr: [u8; 16],
        pub dw_local_scope_id: u32,
        pub dw_local_port: u32,
        pub dw_owning_pid: u32,
    }

    pub const AF_INET: u32 = 2;
    pub const AF_INET6: u32 = 23;
    pub const TCP_TABLE_OWNER_PID_ALL: i32 = 5;
    pub const UDP_TABLE_OWNER_PID: i32 = 1;

    pub type GetExtendedTcpTableFn =
        unsafe extern "system" fn(*mut c_void, *mut u32, i32, u32, i32, u32) -> u32;
    pub type GetExtendedUdpTableFn =
        unsafe extern "system" fn(*mut c_void, *mut u32, i32, u32, i32, u32) -> u32;

    pub struct IpHelperApi {
        pub tcp_table: GetExtendedTcpTableFn,
        pub udp_table: GetExtendedUdpTableFn,
    }

    pub fn load() -> Result<IpHelperApi, String> {
        use crate::sentinel::win_dyn::{load_dll, resolve, to_wide};
        unsafe {
            let module = load_dll(&to_wide("iphlpapi.dll"))?;
            Ok(IpHelperApi {
                tcp_table: resolve(module, c"GetExtendedTcpTable")?,
                udp_table: resolve(module, c"GetExtendedUdpTable")?,
            })
        }
    }
}

#[cfg(windows)]
pub fn collect_network_flows(
    observed_at_unix_ms: u64,
) -> (Vec<NetworkFlow>, StageRecord, Vec<String>) {
    use win_iphelper::{
        AF_INET, AF_INET6, MibTcp6RowOwnerPid, MibTcpRowOwnerPid, MibUdp6RowOwnerPid,
        MibUdpRowOwnerPid, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID, load,
    };

    let mut flows = Vec::new();
    let mut gaps = Vec::new();
    let mut seq = 0usize;

    let api = match load() {
        Ok(api) => api,
        Err(e) => {
            gaps.push(e.clone());
            return (
                flows,
                StageRecord {
                    tool_version: None,
                    duration_ms: None,
                    stage: "network_snapshot".into(),
                    status: StageStatus::Unavailable,
                    detail: Some(e),
                },
                gaps,
            );
        }
    };

    // 1. TCP IPv4
    match fetch_table(|ptr, size| unsafe {
        (api.tcp_table)(ptr, size, 1, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0)
    }) {
        Ok(buf) => unsafe {
            for row in parse_table_rows::<MibTcpRowOwnerPid>(&buf) {
                seq += 1;
                let local_addr = Ipv4Addr::from(row.dw_local_addr.to_ne_bytes()).to_string();
                let local_port = decode_win32_port(row.dw_local_port);
                let state = tcp_state_name(row.dw_state).to_string();
                let (remote_addr, remote_port) = if state == "listen" && row.dw_remote_addr == 0 {
                    (None, None)
                } else {
                    (
                        Some(Ipv4Addr::from(row.dw_remote_addr.to_ne_bytes()).to_string()),
                        Some(decode_win32_port(row.dw_remote_port)),
                    )
                };
                flows.push(NetworkFlow {
                    flow_id: format!("flow-{observed_at_unix_ms}-{seq}"),
                    pid: row.dw_owning_pid,
                    process_key: None,
                    protocol: TransportProtocol::TcpIpv4,
                    local_addr,
                    local_port,
                    remote_addr,
                    remote_port,
                    tcp_state: Some(state),
                    observed_at_unix_ms,
                    bytes_sent: None,
                    bytes_received: None,
                    source: "iphelper:GetExtendedTcpTable".into(),
                });
            }
        },
        Err(e) => gaps.push(format!("TCP IPv4: {e}")),
    }

    // 2. TCP IPv6
    match fetch_table(|ptr, size| unsafe {
        (api.tcp_table)(ptr, size, 1, AF_INET6, TCP_TABLE_OWNER_PID_ALL, 0)
    }) {
        Ok(buf) => unsafe {
            for row in parse_table_rows::<MibTcp6RowOwnerPid>(&buf) {
                seq += 1;
                let local_addr = Ipv6Addr::from(row.uc_local_addr).to_string();
                let local_port = decode_win32_port(row.dw_local_port);
                let state = tcp_state_name(row.dw_state).to_string();
                let remote_ip = Ipv6Addr::from(row.uc_remote_addr);
                let (remote_addr, remote_port) = if state == "listen" && remote_ip.is_unspecified()
                {
                    (None, None)
                } else {
                    (
                        Some(remote_ip.to_string()),
                        Some(decode_win32_port(row.dw_remote_port)),
                    )
                };
                flows.push(NetworkFlow {
                    flow_id: format!("flow-{observed_at_unix_ms}-{seq}"),
                    pid: row.dw_owning_pid,
                    process_key: None,
                    protocol: TransportProtocol::TcpIpv6,
                    local_addr,
                    local_port,
                    remote_addr,
                    remote_port,
                    tcp_state: Some(state),
                    observed_at_unix_ms,
                    bytes_sent: None,
                    bytes_received: None,
                    source: "iphelper:GetExtendedTcpTable6".into(),
                });
            }
        },
        Err(e) => gaps.push(format!("TCP IPv6: {e}")),
    }

    // 3. UDP IPv4
    match fetch_table(|ptr, size| unsafe {
        (api.udp_table)(ptr, size, 1, AF_INET, UDP_TABLE_OWNER_PID, 0)
    }) {
        Ok(buf) => unsafe {
            for row in parse_table_rows::<MibUdpRowOwnerPid>(&buf) {
                seq += 1;
                let local_addr = Ipv4Addr::from(row.dw_local_addr.to_ne_bytes()).to_string();
                let local_port = decode_win32_port(row.dw_local_port);
                flows.push(NetworkFlow {
                    flow_id: format!("flow-{observed_at_unix_ms}-{seq}"),
                    pid: row.dw_owning_pid,
                    process_key: None,
                    protocol: TransportProtocol::UdpIpv4,
                    local_addr,
                    local_port,
                    remote_addr: None,
                    remote_port: None,
                    tcp_state: None,
                    observed_at_unix_ms,
                    bytes_sent: None,
                    bytes_received: None,
                    source: "iphelper:GetExtendedUdpTable".into(),
                });
            }
        },
        Err(e) => gaps.push(format!("UDP IPv4: {e}")),
    }

    // 4. UDP IPv6
    match fetch_table(|ptr, size| unsafe {
        (api.udp_table)(ptr, size, 1, AF_INET6, UDP_TABLE_OWNER_PID, 0)
    }) {
        Ok(buf) => unsafe {
            for row in parse_table_rows::<MibUdp6RowOwnerPid>(&buf) {
                seq += 1;
                let local_addr = Ipv6Addr::from(row.uc_local_addr).to_string();
                let local_port = decode_win32_port(row.dw_local_port);
                flows.push(NetworkFlow {
                    flow_id: format!("flow-{observed_at_unix_ms}-{seq}"),
                    pid: row.dw_owning_pid,
                    process_key: None,
                    protocol: TransportProtocol::UdpIpv6,
                    local_addr,
                    local_port,
                    remote_addr: None,
                    remote_port: None,
                    tcp_state: None,
                    observed_at_unix_ms,
                    bytes_sent: None,
                    bytes_received: None,
                    source: "iphelper:GetExtendedUdpTable6".into(),
                });
            }
        },
        Err(e) => gaps.push(format!("UDP IPv6: {e}")),
    }

    let status = if flows.is_empty() && !gaps.is_empty() {
        StageStatus::Failed
    } else {
        StageStatus::Completed
    };
    let stage = StageRecord {
        tool_version: None,
        duration_ms: None,
        stage: "network_snapshot".into(),
        status,
        detail: Some(format!(
            "{} endpoints TCP/UDP coletados via IP Helper",
            flows.len()
        )),
    };
    (flows, stage, gaps)
}

#[cfg(windows)]
fn fetch_table(call: impl Fn(*mut core::ffi::c_void, *mut u32) -> u32) -> Result<Vec<u32>, String> {
    use windows_sys::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER;

    let mut size = 0u32;
    let first = call(std::ptr::null_mut(), &mut size);
    if first != ERROR_INSUFFICIENT_BUFFER && first != 0 {
        return Err(format!(
            "falha ao consultar tamanho da tabela (código {first})"
        ));
    }
    if size == 0 {
        return Ok(Vec::new());
    }
    let alloc_bytes = size.saturating_add(4096);
    if alloc_bytes > MAX_NET_TABLE_BYTES {
        return Err(format!(
            "tabela excedeu orçamento ({alloc_bytes} > {MAX_NET_TABLE_BYTES} bytes)"
        ));
    }
    let words = (alloc_bytes as usize).div_ceil(4);
    let mut buf = vec![0u32; words];
    let mut actual = (words * 4) as u32;
    let code = call(buf.as_mut_ptr().cast(), &mut actual);
    if code != 0 {
        return Err(format!("leitura da tabela retornou código Win32 {code}"));
    }
    Ok(buf)
}

#[cfg(windows)]
unsafe fn parse_table_rows<T: Copy>(buf: &[u32]) -> Vec<T> {
    if buf.is_empty() {
        return Vec::new();
    }
    let count = buf[0] as usize;
    let total_bytes = std::mem::size_of_val(buf);
    let header_bytes = size_of::<u32>();
    let row_bytes = size_of::<T>();
    if row_bytes == 0 || total_bytes < header_bytes {
        return Vec::new();
    }
    let max_possible = (total_bytes - header_bytes) / row_bytes;
    let safe_count = count.min(max_possible);
    let mut out = Vec::with_capacity(safe_count);
    let base_ptr = unsafe { (buf.as_ptr().cast::<u8>()).add(header_bytes) };
    for idx in 0..safe_count {
        let row_ptr = unsafe { base_ptr.add(idx * row_bytes).cast::<T>() };
        out.push(unsafe { std::ptr::read_unaligned(row_ptr) });
    }
    out
}

#[cfg(not(windows))]
pub fn collect_network_flows(
    _observed_at_unix_ms: u64,
) -> (Vec<NetworkFlow>, StageRecord, Vec<String>) {
    (
        Vec::new(),
        StageRecord {
            tool_version: None,
            duration_ms: None,
            stage: "network_snapshot".into(),
            status: StageStatus::Unavailable,
            detail: Some("coleta TCP/UDP disponível apenas no Windows".into()),
        },
        vec!["sistema operacional fora do escopo Windows".into()],
    )
}

/// Coleta entradas do cache local do cliente DNS (`dnsapi.dll!DnsGetCacheDataTable`), com lacuna
/// explícita quando o cache está vazio ou restrito sem elevação (`WIN-01`).
#[cfg(windows)]
pub fn collect_dns_cache() -> (Vec<DnsCacheEntry>, StageRecord, Vec<String>) {
    use crate::sentinel::win_dyn::{is_elevated, load_dll, pwstr_to_string, resolve, to_wide};
    use core::ffi::c_void;

    #[repr(C)]
    struct RawDnsCacheEntry {
        next: *mut RawDnsCacheEntry,
        name: *mut u16,
        record_type: u16,
        data_length: u16,
        flags: u32,
    }
    type DnsGetCacheDataTableFn = unsafe extern "system" fn(*mut *mut RawDnsCacheEntry) -> i32;
    type DnsFreeFn = unsafe extern "system" fn(*mut c_void, i32);

    let mut entries = Vec::new();
    let mut gaps = Vec::new();

    unsafe {
        let Ok(dnsapi) = load_dll(&to_wide("dnsapi.dll")) else {
            return (
                entries,
                StageRecord {
                    tool_version: None,
                    duration_ms: None,
                    stage: "dns_cache".into(),
                    status: StageStatus::Unavailable,
                    detail: Some("dnsapi.dll indisponível".into()),
                },
                vec!["dnsapi.dll indisponível".into()],
            );
        };
        let (Ok(get_cache), Ok(dns_free)) = (
            resolve::<DnsGetCacheDataTableFn>(dnsapi, c"DnsGetCacheDataTable"),
            resolve::<DnsFreeFn>(dnsapi, c"DnsFree"),
        ) else {
            return (
                entries,
                StageRecord {
                    tool_version: None,
                    duration_ms: None,
                    stage: "dns_cache".into(),
                    status: StageStatus::Unavailable,
                    detail: Some("DnsGetCacheDataTable/DnsFree ausentes em dnsapi.dll".into()),
                },
                vec!["APIs de cache DNS ausentes".into()],
            );
        };

        let mut head: *mut RawDnsCacheEntry = std::ptr::null_mut();
        let ret = get_cache(&mut head);
        if ret == 0 || head.is_null() {
            let elevated = is_elevated();
            let detail = if elevated == Some(false) {
                "cache DNS do sistema vazio ou restrito sem elevação neste build do Windows"
                    .to_string()
            } else {
                "cache DNS do cliente vazio no momento da captura".to_string()
            };
            if elevated == Some(false) {
                gaps.push(detail.clone());
            }
            return (
                entries,
                StageRecord {
                    tool_version: None,
                    duration_ms: None,
                    stage: "dns_cache".into(),
                    status: if elevated == Some(false) {
                        StageStatus::Unavailable
                    } else {
                        StageStatus::Completed
                    },
                    detail: Some(detail),
                },
                gaps,
            );
        }

        let mut cur = head;
        while !cur.is_null() {
            if entries.len() >= MAX_DNS_CACHE_ENTRIES {
                gaps.push(format!(
                    "cache DNS limitado ao orçamento de {MAX_DNS_CACHE_ENTRIES} entradas"
                ));
                break;
            }
            let item = &*cur;
            let name = pwstr_to_string(item.name, 512);
            if !name.is_empty() {
                entries.push(DnsCacheEntry {
                    name,
                    record_type: item.record_type,
                    flags: item.flags,
                    source: "dnsapi:DnsGetCacheDataTable".into(),
                });
            }
            cur = item.next;
        }
        dns_free(head.cast(), 0);
    }

    let total = entries.len();
    (
        entries,
        StageRecord {
            tool_version: None,
            duration_ms: None,
            stage: "dns_cache".into(),
            status: StageStatus::Completed,
            detail: Some(format!("{total} entrada(s) no cache DNS local")),
        },
        gaps,
    )
}

#[cfg(not(windows))]
pub fn collect_dns_cache() -> (Vec<DnsCacheEntry>, StageRecord, Vec<String>) {
    (
        Vec::new(),
        StageRecord {
            tool_version: None,
            duration_ms: None,
            stage: "dns_cache".into(),
            status: StageStatus::Unavailable,
            detail: Some("cache DNS disponível apenas no Windows".into()),
        },
        vec!["sistema operacional fora do escopo Windows".into()],
    )
}
