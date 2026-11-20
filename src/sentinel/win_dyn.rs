//! Helpers dinâmicos Win32 e COM com `LOAD_LIBRARY_SEARCH_SYSTEM32` (`ADR-009`, `ADR-020`).
//! Mantém a tabela estática de imports PE do `cerberus.exe` inalterada para o worker LPAC.

use core::ffi::{CStr, c_void};
use std::ptr::NonNull;

pub const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;

#[link(name = "kernel32")]
unsafe extern "system" {
    pub fn LoadLibraryExW(
        lpLibFileName: *const u16,
        hFile: *mut c_void,
        dwFlags: u32,
    ) -> *mut c_void;
    pub fn GetProcAddress(hModule: *mut c_void, lpProcName: *const u8) -> *mut c_void;
    pub fn GetCurrentProcess() -> *mut c_void;
    pub fn CloseHandle(hObject: *mut c_void) -> i32;
}

pub fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub fn utf16_nul_to_string(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

/// SAFETY: `ptr` deve ser nulo ou apontar para string UTF-16 terminada em NUL legível.
pub unsafe fn pwstr_to_string(ptr: *const u16, max_chars: usize) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    unsafe {
        while len < max_chars && *ptr.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
    }
}

/// SAFETY: carrega exclusivamente de `System32` via `LOAD_LIBRARY_SEARCH_SYSTEM32`.
pub unsafe fn load_dll(wide_name: &[u16]) -> Result<*mut c_void, String> {
    let h = unsafe {
        LoadLibraryExW(
            wide_name.as_ptr(),
            std::ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        )
    };
    if h.is_null() {
        Err(format!(
            "LoadLibraryExW({}) falhou",
            utf16_nul_to_string(wide_name)
        ))
    } else {
        Ok(h)
    }
}

/// SAFETY: `F` deve corresponder exatamente à assinatura ABI do símbolo exportado.
pub unsafe fn resolve<F: Copy>(module: *mut c_void, symbol: &CStr) -> Result<F, String> {
    let ptr = unsafe { GetProcAddress(module, symbol.as_ptr().cast()) };
    if ptr.is_null() {
        Err(format!("símbolo ausente: {:?}", symbol))
    } else {
        Ok(unsafe { std::mem::transmute_copy::<*mut c_void, F>(&ptr) })
    }
}

/// Verifica se o token do processo atual está elevado (`TokenElevation`).
pub fn is_elevated() -> Option<bool> {
    type OpenProcessTokenFn = unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void) -> i32;
    type GetTokenInformationFn =
        unsafe extern "system" fn(*mut c_void, i32, *mut c_void, u32, *mut u32) -> i32;
    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_ELEVATION: i32 = 20;

    unsafe {
        let adv = load_dll(&to_wide("advapi32.dll")).ok()?;
        let open_tok = resolve::<OpenProcessTokenFn>(adv, c"OpenProcessToken").ok()?;
        let get_info = resolve::<GetTokenInformationFn>(adv, c"GetTokenInformation").ok()?;
        let mut token = std::ptr::null_mut();
        if open_tok(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 || token.is_null() {
            return None;
        }
        let mut elevation = 0u32;
        let mut ret_len = 0u32;
        let ok = get_info(
            token,
            TOKEN_ELEVATION,
            (&raw mut elevation).cast(),
            size_of::<u32>() as u32,
            &mut ret_len,
        );
        CloseHandle(token);
        (ok != 0).then_some(elevation != 0)
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Guid {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}

impl Guid {
    pub const fn new(data1: u32, data2: u16, data3: u16, data4: [u8; 8]) -> Self {
        Self {
            data1,
            data2,
            data3,
            data4,
        }
    }
}

/// Layout x64/x86 de `VARIANT` (`oaidl.h`, 24 bytes em x64).
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Variant {
    pub vt: u16,
    pub w_reserved1: u16,
    pub w_reserved2: u16,
    pub w_reserved3: u16,
    pub data: [usize; 2],
}

impl Variant {
    pub fn i4(v: i32) -> Self {
        Self {
            vt: 3, // VT_I4
            w_reserved1: 0,
            w_reserved2: 0,
            w_reserved3: 0,
            data: [v as isize as usize, 0],
        }
    }
}

pub struct VariantGuard {
    pub raw: Variant,
    clear_fn: unsafe extern "system" fn(*mut Variant) -> i32,
}

impl VariantGuard {
    pub fn new(api: &OleApi) -> Self {
        Self {
            raw: Variant::default(),
            clear_fn: api.variant_clear,
        }
    }
}

impl Drop for VariantGuard {
    fn drop(&mut self) {
        // SAFETY: `raw` é um VARIANT inicializado e `clear_fn` vem da `oleaut32.dll`.
        unsafe {
            let _ = (self.clear_fn)(&mut self.raw);
        }
    }
}

pub struct BStr {
    ptr: *mut u16,
    free_fn: unsafe extern "system" fn(*mut u16),
    len_fn: unsafe extern "system" fn(*const u16) -> u32,
}

impl BStr {
    pub fn from_str(api: &OleApi, s: &str) -> Result<Self, String> {
        let wide: Vec<u16> = s.encode_utf16().collect();
        let len = u32::try_from(wide.len()).map_err(|_| "BSTR excedeu limite u32".to_string())?;
        // SAFETY: `wide` é buffer válido por `len` elementos UTF-16.
        let ptr = unsafe { (api.sys_alloc_string_len)(wide.as_ptr(), len) };
        if ptr.is_null() {
            return Err("SysAllocStringLen retornou nulo".into());
        }
        Ok(Self {
            ptr,
            free_fn: api.sys_free_string,
            len_fn: api.sys_string_len,
        })
    }

    /// SAFETY: `ptr` deve ser um BSTR válido retornado por COM ou nulo.
    pub unsafe fn from_raw(api: &OleApi, ptr: *mut u16) -> Option<Self> {
        if ptr.is_null() {
            return None;
        }
        Some(Self {
            ptr,
            free_fn: api.sys_free_string,
            len_fn: api.sys_string_len,
        })
    }

    pub fn as_ptr(&self) -> *mut u16 {
        self.ptr
    }

    pub fn to_string_lossy(&self) -> String {
        if self.ptr.is_null() {
            return String::new();
        }
        // SAFETY: `ptr` é BSTR válido mantido por esta instância.
        unsafe {
            let len = ((self.len_fn)(self.ptr) as usize).min(16_384);
            String::from_utf16_lossy(std::slice::from_raw_parts(self.ptr, len))
        }
    }
}

impl Drop for BStr {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            // SAFETY: `ptr` foi alocado por SysAllocString* e não foi liberado.
            unsafe { (self.free_fn)(self.ptr) };
        }
    }
}

pub struct ComPtr(NonNull<*const *const c_void>);

impl ComPtr {
    /// SAFETY: `raw` deve ser um ponteiro válido para um objeto COM cuja vtable inicia com `IUnknown`.
    pub unsafe fn from_raw(raw: *mut c_void) -> Option<Self> {
        NonNull::new(raw.cast()).map(Self)
    }

    pub fn as_raw(&self) -> *mut c_void {
        self.0.as_ptr().cast()
    }

    /// SAFETY: `slot` deve estar dentro da vtable da interface concreta deste objeto.
    pub unsafe fn slot(&self, index: usize) -> *const c_void {
        unsafe {
            let vtbl = *self.0.as_ptr();
            *vtbl.add(index)
        }
    }

    pub fn query_interface(&self, iid: &Guid) -> Result<ComPtr, i32> {
        type QiFn = unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32;
        let mut out = std::ptr::null_mut();
        // SAFETY: slot 0 de todo objeto COM é `IUnknown::QueryInterface`.
        let hr = unsafe {
            let f: QiFn = std::mem::transmute(self.slot(0));
            f(self.as_raw(), iid, &mut out)
        };
        if hr < 0 {
            return Err(hr);
        }
        unsafe { ComPtr::from_raw(out) }.ok_or(-2147467261i32) // E_POINTER
    }
}

impl Drop for ComPtr {
    fn drop(&mut self) {
        type ReleaseFn = unsafe extern "system" fn(*mut c_void) -> u32;
        // SAFETY: slot 2 de todo objeto COM é `IUnknown::Release`.
        unsafe {
            let f: ReleaseFn = std::mem::transmute(self.slot(2));
            f(self.as_raw());
        }
    }
}

pub struct OleApi {
    co_init_ex: unsafe extern "system" fn(*mut c_void, u32) -> i32,
    co_uninit: unsafe extern "system" fn(),
    co_create_instance: unsafe extern "system" fn(
        *const Guid,
        *mut c_void,
        u32,
        *const Guid,
        *mut *mut c_void,
    ) -> i32,
    co_set_proxy_blanket: unsafe extern "system" fn(
        *mut c_void,
        u32,
        u32,
        *const u16,
        u32,
        u32,
        *mut c_void,
        u32,
    ) -> i32,
    sys_alloc_string_len: unsafe extern "system" fn(*const u16, u32) -> *mut u16,
    sys_free_string: unsafe extern "system" fn(*mut u16),
    sys_string_len: unsafe extern "system" fn(*const u16) -> u32,
    variant_clear: unsafe extern "system" fn(*mut Variant) -> i32,
}

pub struct ComGuard {
    should_uninit: bool,
    co_uninit: unsafe extern "system" fn(),
}

impl Drop for ComGuard {
    fn drop(&mut self) {
        if self.should_uninit {
            // SAFETY: pareado exclusivamente quando `CoInitializeEx` retornou S_OK ou S_FALSE.
            unsafe { (self.co_uninit)() };
        }
    }
}

impl OleApi {
    pub fn load() -> Result<Self, String> {
        unsafe {
            let ole32 = load_dll(&to_wide("ole32.dll"))?;
            let oleaut = load_dll(&to_wide("oleaut32.dll"))?;
            Ok(Self {
                co_init_ex: resolve(ole32, c"CoInitializeEx")?,
                co_uninit: resolve(ole32, c"CoUninitialize")?,
                co_create_instance: resolve(ole32, c"CoCreateInstance")?,
                co_set_proxy_blanket: resolve(ole32, c"CoSetProxyBlanket")?,
                sys_alloc_string_len: resolve(oleaut, c"SysAllocStringLen")?,
                sys_free_string: resolve(oleaut, c"SysFreeString")?,
                sys_string_len: resolve(oleaut, c"SysStringLen")?,
                variant_clear: resolve(oleaut, c"VariantClear")?,
            })
        }
    }

    pub fn init_thread(&self) -> Result<ComGuard, String> {
        const COINIT_MULTITHREADED: u32 = 0x0;
        const RPC_E_CHANGED_MODE: i32 = 0x8001_0106u32 as i32;
        // SAFETY: `co_init_ex` é função padrão do `ole32.dll`.
        let hr = unsafe { (self.co_init_ex)(std::ptr::null_mut(), COINIT_MULTITHREADED) };
        if hr == 0 || hr == 1 {
            Ok(ComGuard {
                should_uninit: true,
                co_uninit: self.co_uninit,
            })
        } else if hr == RPC_E_CHANGED_MODE {
            // Thread já inicializada (ex.: WebView2/STA); não chamar CoUninitialize ao sair.
            Ok(ComGuard {
                should_uninit: false,
                co_uninit: self.co_uninit,
            })
        } else {
            Err(format!("CoInitializeEx falhou (HRESULT 0x{hr:08X})"))
        }
    }

    pub fn create_instance(&self, clsid: &Guid, iid: &Guid) -> Result<ComPtr, i32> {
        const CLSCTX_INPROC_SERVER: u32 = 0x1;
        let mut obj = std::ptr::null_mut();
        // SAFETY: ponteiros válidos de CLSID, IID e saída.
        let hr = unsafe {
            (self.co_create_instance)(
                clsid,
                std::ptr::null_mut(),
                CLSCTX_INPROC_SERVER,
                iid,
                &mut obj,
            )
        };
        if hr < 0 {
            return Err(hr);
        }
        unsafe { ComPtr::from_raw(obj) }.ok_or(-2147467261i32)
    }

    pub fn set_wbem_proxy_blanket(&self, proxy: &ComPtr) -> Result<(), i32> {
        const RPC_C_AUTHN_WINNT: u32 = 10;
        const RPC_C_AUTHZ_NONE: u32 = 0;
        const RPC_C_AUTHN_LEVEL_CALL: u32 = 3;
        const RPC_C_IMP_LEVEL_IMPERSONATE: u32 = 3;
        const EOAC_NONE: u32 = 0;
        // SAFETY: configura autenticação padrão de chamada para `IWbemServices`.
        let hr = unsafe {
            (self.co_set_proxy_blanket)(
                proxy.as_raw(),
                RPC_C_AUTHN_WINNT,
                RPC_C_AUTHZ_NONE,
                std::ptr::null(),
                RPC_C_AUTHN_LEVEL_CALL,
                RPC_C_IMP_LEVEL_IMPERSONATE,
                std::ptr::null_mut(),
                EOAC_NONE,
            )
        };
        if hr < 0 { Err(hr) } else { Ok(()) }
    }

    pub fn variant_to_bstr(&self, var: &Variant) -> Option<String> {
        if var.vt != 8 {
            return None;
        }
        let ptr = var.data[0] as *const u16;
        if ptr.is_null() {
            return None;
        }
        // SAFETY: `VT_BSTR` armazena um BSTR válido em `data[0]`.
        unsafe {
            let len = ((self.sys_string_len)(ptr) as usize).min(16_384);
            Some(String::from_utf16_lossy(std::slice::from_raw_parts(
                ptr, len,
            )))
        }
    }
}
