//! Lançamento de processos contidos: o worker (ADR-009) e as ferramentas externas (ADR-016).
//! No Windows: AppContainer LPAC sem capacidades (sem acesso a arquivos do usuário nem rede), um
//! perfil por chamador, criado suspenso, colocado num Job Object (memória, número de processos,
//! encerramento com o job) e só então retomado. Fora do Windows: processo comum, sem contenção.

use std::io::{Read, Write};
use std::path::Path;

/// Perfil AppContainer do worker de parsing.
pub const WORKER_PROFILE: &str = "Cerberus.ParserWorker";

/// O que lançar e com quais limites.
pub struct Launch<'a> {
    /// Nome do perfil AppContainer; cada perfil tem SID e pasta privada próprios.
    pub profile: &'a str,
    pub exe: &'a Path,
    /// Argumentos estruturados, citados um a um; nunca passam por shell.
    pub args: &'a [String],
    /// Arquivo ou pasta que recebe leitura e execução para o SID do perfil.
    pub grant: &'a Path,
    pub max_memory: u64,
    pub max_processes: u32,
    /// LPAC: perde também o acesso concedido a "todos os pacotes de aplicativo" (ADR-009).
    /// Só o AppContainer comum quando o EXP-08 mostrou que a ferramenta não carrega em LPAC.
    pub lpac: bool,
    /// Variáveis extras, já validadas pelo manifesto; nunca substituem o ambiente-base.
    pub env: &'a std::collections::BTreeMap<String, String>,
}

/// Processo contido em execução, com os três canais padrão.
pub struct Sandboxed {
    pub stdin: Box<dyn Write + Send>,
    pub stdout: Box<dyn Read + Send>,
    pub stderr: Box<dyn Read + Send>,
    inner: imp::Process,
}

impl Sandboxed {
    /// Worker de parsing: o próprio binário com `worker`, um processo.
    pub fn spawn(exe: &Path, max_memory: u64) -> Result<Self, String> {
        Self::launch(&Launch {
            profile: WORKER_PROFILE,
            exe,
            args: &["worker".to_string()],
            grant: exe,
            max_memory,
            max_processes: 1,
            lpac: true,
            env: &std::collections::BTreeMap::new(),
        })
    }

    pub fn launch(launch: &Launch) -> Result<Self, String> {
        let (inner, stdin, stdout, stderr) = imp::spawn(launch)?;
        Ok(Self {
            stdin,
            stdout,
            stderr,
            inner,
        })
    }

    /// Código de saída se o processo terminou.
    pub fn try_wait(&mut self) -> Result<Option<i32>, String> {
        self.inner.try_wait()
    }

    pub fn kill(&mut self) {
        self.inner.kill();
    }

    pub fn peak_memory(&self) -> Option<u64> {
        self.inner.peak_memory()
    }
}

/// Remove o perfil AppContainer criado para o worker (Windows); no-op em outros sistemas.
pub fn remove_profile() -> Result<(), String> {
    imp::remove_profile(WORKER_PROFILE)
}

/// Remove um perfil AppContainer pelo nome (ferramentas externas).
pub fn remove_profile_named(profile: &str) -> Result<(), String> {
    imp::remove_profile(profile)
}

/// Pasta privada do AppContainer (`...\Packages\<perfil>\AC\Temp`), a única em que o worker pode
/// escrever. Usada como rascunho do extrator de RAR (ADR-013).
pub fn scratch_dir() -> Result<std::path::PathBuf, String> {
    imp::scratch_dir(WORKER_PROFILE)
}

/// Pasta privada de outro perfil: entrada de uma ferramenta externa (ADR-016).
pub fn scratch_dir_of(profile: &str) -> Result<std::path::PathBuf, String> {
    imp::scratch_dir(profile)
}

/// Linha de comando do Windows com cada argumento citado pelas regras do MSVCRT
/// (`CommandLineToArgvW`): barras antes de aspas são dobradas e aspas são escapadas.
pub fn command_line(exe: &Path, args: &[String]) -> String {
    let mut line = quote(&exe.display().to_string());
    for arg in args {
        line.push(' ');
        line.push_str(&quote(arg));
    }
    line
}

fn quote(arg: &str) -> String {
    if !arg.is_empty() && !arg.contains([' ', '\t', '"']) {
        return arg.to_string();
    }
    let mut out = String::from('"');
    let mut slashes = 0;
    for c in arg.chars() {
        match c {
            '\\' => slashes += 1,
            '"' => {
                out.extend(std::iter::repeat_n('\\', slashes * 2 + 1));
                out.push('"');
                slashes = 0;
            }
            _ => {
                out.extend(std::iter::repeat_n('\\', slashes));
                out.push(c);
                slashes = 0;
            }
        }
    }
    out.extend(std::iter::repeat_n('\\', slashes * 2));
    out.push('"');
    out
}

type Spawned = (
    imp::Process,
    Box<dyn Write + Send>,
    Box<dyn Read + Send>,
    Box<dyn Read + Send>,
);

#[cfg(windows)]
mod imp {
    use std::collections::{HashMap, HashSet};
    use std::ffi::OsStr;
    use std::fs::File;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{FromRawHandle, RawHandle};
    use std::path::Path;
    use std::path::PathBuf;
    use std::sync::{Mutex, OnceLock};

    use windows_sys::Win32::Foundation::{
        CloseHandle, GENERIC_EXECUTE, GENERIC_READ, HANDLE, HANDLE_FLAG_INHERIT, LocalFree,
        SetHandleInformation, WAIT_ABANDONED, WAIT_OBJECT_0,
    };
    use windows_sys::Win32::Security::Authorization::{
        EXPLICIT_ACCESS_W, GRANT_ACCESS, GetNamedSecurityInfoW, NO_MULTIPLE_TRUSTEE,
        SE_FILE_OBJECT, SetEntriesInAclW, SetNamedSecurityInfoW, TRUSTEE_IS_SID,
        TRUSTEE_IS_UNKNOWN, TRUSTEE_W,
    };
    use windows_sys::Win32::Security::Isolation::{
        CreateAppContainerProfile, DeleteAppContainerProfile,
        DeriveAppContainerSidFromAppContainerName,
    };
    use windows_sys::Win32::Security::{
        ACL, DACL_SECURITY_INFORMATION, FreeSid, NO_INHERITANCE, PSECURITY_DESCRIPTOR, PSID,
        SECURITY_ATTRIBUTES, SECURITY_CAPABILITIES, SUB_CONTAINERS_AND_OBJECTS_INHERIT,
    };
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
        JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOB_OBJECT_LIMIT_PROCESS_MEMORY, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JobObjectExtendedLimitInformation, QueryInformationJobObject, SetInformationJobObject,
        TerminateJobObject,
    };
    use windows_sys::Win32::System::Pipes::CreatePipe;
    use windows_sys::Win32::System::Threading::{
        CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateMutexW,
        CreateProcessW, DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT,
        GetExitCodeProcess, InitializeProcThreadAttributeList,
        PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
        PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, PROCESS_INFORMATION, ReleaseMutex,
        ResumeThread, STARTF_USESTDHANDLES, STARTUPINFOEXW, TerminateProcess,
        UpdateProcThreadAttribute, WaitForSingleObject,
    };

    use super::{Launch, Spawned};

    const JOB_INFO_LEN: u32 = std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32;

    fn wide(s: impl AsRef<OsStr>) -> Vec<u16> {
        s.as_ref().encode_wide().chain(Some(0)).collect()
    }

    fn last_error(call: &str) -> String {
        format!("{call}: {}", std::io::Error::last_os_error())
    }

    /// Handle fechado ao sair de escopo.
    struct Owned(HANDLE);

    impl Owned {
        fn take(mut self) -> HANDLE {
            std::mem::replace(&mut self.0, std::ptr::null_mut())
        }
    }

    impl Drop for Owned {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: handle obtido de uma API do Windows e fechado uma única vez.
                unsafe { CloseHandle(self.0) };
            }
        }
    }

    /// SID do AppContainer, liberado com FreeSid.
    struct Sid(PSID);

    // SAFETY: o SID é imutável depois de criado e só é lido; pode ser compartilhado entre threads.
    unsafe impl Send for Sid {}
    unsafe impl Sync for Sid {}

    /// SID obtido uma vez por perfil e processo: criar ou consultar o perfil custa uma ida ao
    /// registro. Os poucos perfis (worker e ferramentas) vivem até o fim do processo.
    fn cached_sid(profile: &str) -> Result<&'static Sid, String> {
        static SIDS: OnceLock<Mutex<HashMap<String, &'static Sid>>> = OnceLock::new();
        let mut sids = SIDS
            .get_or_init(Default::default)
            .lock()
            .map_err(|_| "cache de SIDs envenenado".to_string())?;
        if let Some(sid) = sids.get(profile) {
            return Ok(sid);
        }
        let sid: &'static Sid = Box::leak(Box::new(app_container_sid(profile)?));
        sids.insert(profile.to_string(), sid);
        Ok(sid)
    }

    impl Drop for Sid {
        fn drop(&mut self) {
            // SAFETY: SID alocado por DeriveAppContainerSidFromAppContainerName.
            unsafe { FreeSid(self.0) };
        }
    }

    pub fn scratch_dir(profile: &str) -> Result<PathBuf, String> {
        static DIRS: OnceLock<Mutex<HashMap<String, PathBuf>>> = OnceLock::new();
        let dirs = DIRS.get_or_init(Default::default);
        if let Some(dir) = dirs.lock().ok().and_then(|d| d.get(profile).cloned()) {
            return Ok(dir);
        }
        let dir = container_folder(profile)?;
        if let Ok(mut d) = dirs.lock() {
            d.insert(profile.to_string(), dir.clone());
        }
        Ok(dir)
    }

    fn container_folder(profile: &str) -> Result<PathBuf, String> {
        use std::os::windows::ffi::OsStringExt;
        use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
        use windows_sys::Win32::Security::Isolation::GetAppContainerFolderPath;
        use windows_sys::Win32::System::Com::CoTaskMemFree;

        {
            let sid = cached_sid(profile)?;
            let mut text: *mut u16 = std::ptr::null_mut();
            // SAFETY: SID válido; a API aloca a string, liberada com LocalFree.
            if unsafe { ConvertSidToStringSidW(sid.0, &mut text) } == 0 {
                return Err(last_error("ConvertSidToStringSidW"));
            }
            let mut folder: *mut u16 = std::ptr::null_mut();
            // SAFETY: `text` é a string do SID terminada em zero; a API aloca `folder`.
            let hr = unsafe { GetAppContainerFolderPath(text, &mut folder) };
            // SAFETY: alocada por ConvertSidToStringSidW.
            unsafe { LocalFree(text.cast()) };
            if hr < 0 || folder.is_null() {
                return Err(format!("GetAppContainerFolderPath: HRESULT {hr:#x}"));
            }
            // SAFETY: string terminada em zero alocada pela API, liberada com CoTaskMemFree.
            let path = unsafe {
                let len = (0..).take_while(|&i| *folder.add(i) != 0).count();
                let path = std::ffi::OsString::from_wide(std::slice::from_raw_parts(folder, len));
                CoTaskMemFree(folder.cast());
                std::path::PathBuf::from(path)
            };
            let temp = path.join("Temp");
            Ok(if temp.is_dir() { temp } else { path })
        }
    }

    /// HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS).
    const ALREADY_EXISTS: i32 = 0x8007_00B7_u32 as i32;
    /// Espera máxima pelo mutex do perfil; esgotada, o item vira lacuna em vez de travar o scan.
    const PROFILE_LOCK_MS: u32 = 10_000;

    /// SID do perfil AppContainer, criando o perfil na primeira execução. O Windows exige o perfil
    /// para criar o diretório de objetos do contêiner; só o SID derivado não basta.
    fn app_container_sid(profile: &str) -> Result<Sid, String> {
        // Chamadas simultâneas de processos distintos falham ao disputar o registro do perfil
        // (E_UNEXPECTED, ERROR_KEY_DELETED, ERROR_BAD_ENVIRONMENT); o mutex da sessão serializa.
        let lock_name = wide(format!("Local\\{profile}.Profile"));
        // SAFETY: nome terminado em zero; atributos nulos e sem posse inicial.
        let lock = Owned(unsafe { CreateMutexW(std::ptr::null(), 0, lock_name.as_ptr()) });
        if lock.0.is_null() {
            return Err(last_error("CreateMutexW"));
        }
        // SAFETY: handle de mutex válido. Abandono só indica dono encerrado; o perfil segue íntegro.
        let waited = unsafe { WaitForSingleObject(lock.0, PROFILE_LOCK_MS) };
        if waited != WAIT_OBJECT_0 && waited != WAIT_ABANDONED {
            return Err(format!("mutex do perfil AppContainer: espera {waited:#x}"));
        }
        let result = create_or_open_profile(profile);
        // SAFETY: mutex adquirido acima por esta thread.
        unsafe { ReleaseMutex(lock.0) };
        result
    }

    fn create_or_open_profile(profile: &str) -> Result<Sid, String> {
        let name = wide(profile);
        let display = wide(profile);
        let mut sid: PSID = std::ptr::null_mut();
        // SAFETY: strings terminadas em zero, sem capacidades; a API aloca o SID em `sid`.
        let hr = unsafe {
            CreateAppContainerProfile(
                name.as_ptr(),
                display.as_ptr(),
                display.as_ptr(),
                std::ptr::null(),
                0,
                &mut sid,
            )
        };
        if hr == ALREADY_EXISTS {
            // SAFETY: nome terminado em zero; a API aloca o SID em `sid`.
            let hr = unsafe { DeriveAppContainerSidFromAppContainerName(name.as_ptr(), &mut sid) };
            if hr < 0 {
                return Err(format!(
                    "DeriveAppContainerSidFromAppContainerName: HRESULT {hr:#x}"
                ));
            }
        } else if hr < 0 {
            return Err(format!("CreateAppContainerProfile: HRESULT {hr:#x}"));
        }
        if sid.is_null() {
            return Err("AppContainer sem SID".to_string());
        }
        Ok(Sid(sid))
    }

    /// Remove o perfil AppContainer do usuário. A ACE já concedida no binário fica órfã e inócua.
    pub fn remove_profile(profile: &str) -> Result<(), String> {
        let name = wide(profile);
        // SAFETY: nome terminado em zero.
        let hr = unsafe { DeleteAppContainerProfile(name.as_ptr()) };
        if hr < 0 {
            return Err(format!("DeleteAppContainerProfile: HRESULT {hr:#x}"));
        }
        Ok(())
    }

    /// Concede leitura e execução ao SID do AppContainer, uma vez por caminho e perfil. Sem isso o
    /// processo não carrega a própria imagem fora de pastas do sistema. Numa pasta, a ACE é
    /// herdável e vale para os arquivos dela (DLLs e banco de uma ferramenta).
    fn grant_image_access(target: &Path, profile: &str, sid: &Sid) -> Result<(), String> {
        static DONE: OnceLock<Mutex<HashSet<(PathBuf, String)>>> = OnceLock::new();
        let key = (target.to_path_buf(), profile.to_string());
        let done = DONE.get_or_init(Default::default);
        if done.lock().is_ok_and(|d| d.contains(&key)) {
            return Ok(());
        }
        let inheritance = if target.is_dir() {
            SUB_CONTAINERS_AND_OBJECTS_INHERIT
        } else {
            NO_INHERITANCE
        };
        let result = {
            let path = wide(target);
            let mut dacl: *mut ACL = std::ptr::null_mut();
            let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
            // SAFETY: caminho terminado em zero; `dacl` aponta para dentro de `sd`, liberado abaixo.
            let err = unsafe {
                GetNamedSecurityInfoW(
                    path.as_ptr(),
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    &mut dacl,
                    std::ptr::null_mut(),
                    &mut sd,
                )
            };
            if err != 0 {
                return Err(format!("GetNamedSecurityInfoW: erro {err}"));
            }
            let entry = EXPLICIT_ACCESS_W {
                grfAccessPermissions: GENERIC_READ | GENERIC_EXECUTE,
                grfAccessMode: GRANT_ACCESS,
                grfInheritance: inheritance,
                Trustee: TRUSTEE_W {
                    pMultipleTrustee: std::ptr::null_mut(),
                    MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
                    TrusteeForm: TRUSTEE_IS_SID,
                    TrusteeType: TRUSTEE_IS_UNKNOWN,
                    ptstrName: sid.0.cast(),
                },
            };
            let mut new_dacl: *mut ACL = std::ptr::null_mut();
            // SAFETY: uma entrada válida; a API aloca `new_dacl` com LocalAlloc.
            let err = unsafe { SetEntriesInAclW(1, &entry, dacl, &mut new_dacl) };
            let result = if err != 0 {
                Err(format!("SetEntriesInAclW: erro {err}"))
            } else {
                // SAFETY: caminho terminado em zero e DACL recém-montada.
                let err = unsafe {
                    SetNamedSecurityInfoW(
                        path.as_ptr(),
                        SE_FILE_OBJECT,
                        DACL_SECURITY_INFORMATION,
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                        new_dacl,
                        std::ptr::null(),
                    )
                };
                // SAFETY: memória alocada por SetEntriesInAclW.
                unsafe { LocalFree(new_dacl.cast()) };
                // Pasta do sistema (ex.: Program Files) pode negar escrita e já liberar leitura.
                if err != 0 {
                    Err(format!("SetNamedSecurityInfoW: erro {err}"))
                } else {
                    Ok(())
                }
            };
            // SAFETY: descritor alocado por GetNamedSecurityInfoW.
            unsafe { LocalFree(sd) };
            result
        };
        if result.is_ok()
            && let Ok(mut d) = done.lock()
        {
            d.insert(key);
        }
        result
    }

    /// Pipe anônimo; só a ponta do filho é herdável.
    fn pipe(child_reads: bool) -> Result<(Owned, Owned), String> {
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: std::ptr::null_mut(),
            bInheritHandle: 1,
        };
        let (mut read, mut write): (HANDLE, HANDLE) = (std::ptr::null_mut(), std::ptr::null_mut());
        // SAFETY: ponteiros de saída válidos; atributos pedem handles herdáveis.
        if unsafe { CreatePipe(&mut read, &mut write, &sa, 0) } == 0 {
            return Err(last_error("CreatePipe"));
        }
        let (read, write) = (Owned(read), Owned(write));
        let (parent, child) = if child_reads {
            (write, read)
        } else {
            (read, write)
        };
        // SAFETY: handle válido recém-criado.
        if unsafe { SetHandleInformation(parent.0, HANDLE_FLAG_INHERIT, 0) } == 0 {
            return Err(last_error("SetHandleInformation"));
        }
        Ok((parent, child))
    }

    pub struct Process {
        process: Owned,
        job: Owned,
    }

    fn create_job(max_memory: u64, max_processes: u32) -> Result<Owned, String> {
        // SAFETY: atributos e nome nulos criam um job anônimo.
        let job = Owned(unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) });
        if job.0.is_null() {
            return Err(last_error("CreateJobObjectW"));
        }
        // SAFETY: struct POD da API; zero é valor inicial válido.
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_PROCESS_MEMORY
            | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
            | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
        info.BasicLimitInformation.ActiveProcessLimit = max_processes.max(1);
        info.ProcessMemoryLimit = usize::try_from(max_memory).unwrap_or(usize::MAX);
        // SAFETY: ponteiro e tamanho correspondem à classe JobObjectExtendedLimitInformation.
        let ok = unsafe {
            SetInformationJobObject(
                job.0,
                JobObjectExtendedLimitInformation,
                (&raw const info).cast(),
                JOB_INFO_LEN,
            )
        };
        if ok == 0 {
            return Err(last_error("SetInformationJobObject"));
        }
        Ok(job)
    }

    pub fn spawn(launch: &Launch) -> Result<Spawned, String> {
        let exe = launch.exe;
        let sid = cached_sid(launch.profile)?;
        // Falha ao ajustar a ACL não impede tentar: a imagem pode já ser legível (ex.: Program Files).
        let acl_note = grant_image_access(launch.grant, launch.profile, sid).err();
        let job = create_job(launch.max_memory, launch.max_processes)?;
        let (stdin_parent, stdin_child) = pipe(true)?;
        let (stdout_parent, stdout_child) = pipe(false)?;
        let (stderr_parent, stderr_child) = pipe(false)?;

        let caps = SECURITY_CAPABILITIES {
            AppContainerSid: sid.0,
            Capabilities: std::ptr::null_mut(),
            CapabilityCount: 0,
            Reserved: 0,
        };
        let inherited = [stdin_child.0, stdout_child.0, stderr_child.0];
        // PROCESS_CREATION_ALL_APPLICATION_PACKAGES_OPT_OUT (1) para LPAC; 0 é o AppContainer comum.
        let lpac_opt_out: u32 = u32::from(launch.lpac);
        let mut size = 0usize;
        // SAFETY: primeira chamada só consulta o tamanho necessário (falha esperada).
        unsafe { InitializeProcThreadAttributeList(std::ptr::null_mut(), 3, 0, &mut size) };
        let mut attr_buf = vec![0usize; size.div_ceil(std::mem::size_of::<usize>())];
        let attrs = attr_buf.as_mut_ptr().cast();
        // SAFETY: buffer alinhado e com o tamanho informado pela API.
        if unsafe { InitializeProcThreadAttributeList(attrs, 3, 0, &mut size) } == 0 {
            return Err(last_error("InitializeProcThreadAttributeList"));
        }
        // SAFETY: `caps`, `inherited` e `lpac_opt_out` vivem até depois de CreateProcessW.
        let ok = unsafe {
            UpdateProcThreadAttribute(
                attrs,
                0,
                PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES as usize,
                (&raw const caps).cast(),
                std::mem::size_of::<SECURITY_CAPABILITIES>(),
                std::ptr::null_mut(),
                std::ptr::null(),
            ) != 0
                && UpdateProcThreadAttribute(
                    attrs,
                    0,
                    PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                    inherited.as_ptr().cast(),
                    std::mem::size_of_val(&inherited),
                    std::ptr::null_mut(),
                    std::ptr::null(),
                ) != 0
                // LPAC: sem o SID de todos os pacotes, o que só libera acesso a qualquer AppContainer
                // fica fora de alcance (T-WRK-03/lpac-nega-todos-os-pacotes).
                && UpdateProcThreadAttribute(
                    attrs,
                    0,
                    PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY as usize,
                    (&raw const lpac_opt_out).cast(),
                    std::mem::size_of::<u32>(),
                    std::ptr::null_mut(),
                    std::ptr::null(),
                ) != 0
        };
        if !ok {
            // SAFETY: lista inicializada acima.
            unsafe { DeleteProcThreadAttributeList(attrs) };
            return Err(last_error("UpdateProcThreadAttribute"));
        }

        // SAFETY: struct POD; zero é valor inicial válido.
        let mut si: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
        si.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
        si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        si.StartupInfo.hStdInput = stdin_child.0;
        si.StartupInfo.hStdOutput = stdout_child.0;
        si.StartupInfo.hStdError = stderr_child.0;
        si.lpAttributeList = attrs;

        let system_root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
        // Ambiente mínimo. Para AppContainer o Windows reescreve TEMP e LOCALAPPDATA para a pasta
        // do contêiner a partir do perfil do usuário; sem essas variáveis a criação falha (erro 203).
        // Os valores são só caminhos: o contêiner continua sem acesso às pastas do usuário.
        let mut env: Vec<u16> = Vec::new();
        for key in [
            "SystemRoot",
            "SystemDrive",
            "USERPROFILE",
            "LOCALAPPDATA",
            "TEMP",
            "TMP",
        ] {
            if let Some(value) = std::env::var_os(key) {
                env.extend(OsStr::new(key).encode_wide());
                env.push(u16::from(b'='));
                env.extend(value.encode_wide());
                env.push(0);
            }
        }
        for (key, value) in launch.env {
            env.extend(OsStr::new(key).encode_wide());
            env.push(u16::from(b'='));
            env.extend(OsStr::new(value).encode_wide());
            env.push(0);
        }
        env.push(0);
        // Diretório de trabalho legível pelo AppContainer; pastas do usuário não são.
        let cwd = wide(Path::new(&system_root).join("System32"));
        let application = wide(exe);
        let mut command_line = wide(super::command_line(exe, launch.args));
        // SAFETY: zero é valor inicial válido para a struct de saída.
        let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
        // SAFETY: strings terminadas em zero, bloco de ambiente terminado em zero duplo, lista de
        // atributos válida e handles herdáveis restritos pela HANDLE_LIST.
        let created = unsafe {
            CreateProcessW(
                application.as_ptr(),
                command_line.as_mut_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                1,
                EXTENDED_STARTUPINFO_PRESENT
                    | CREATE_SUSPENDED
                    | CREATE_UNICODE_ENVIRONMENT
                    | CREATE_NO_WINDOW,
                env.as_ptr().cast(),
                cwd.as_ptr(),
                &si.StartupInfo,
                &mut pi,
            )
        };
        let create_error = last_error("CreateProcessW");
        // SAFETY: lista inicializada acima; não é mais usada.
        unsafe { DeleteProcThreadAttributeList(attrs) };
        drop((stdin_child, stdout_child, stderr_child));
        if created == 0 {
            return Err(match acl_note {
                Some(note) => format!("{create_error} ({note})"),
                None => create_error,
            });
        }
        let process = Owned(pi.hProcess);
        let thread = Owned(pi.hThread);

        // O processo só roda depois de estar no job: nenhuma instrução executa sem os limites.
        // SAFETY: handles válidos devolvidos por CreateProcessW.
        if unsafe { AssignProcessToJobObject(job.0, process.0) } == 0 {
            let error = last_error("AssignProcessToJobObject");
            // SAFETY: processo suspenso criado acima.
            unsafe { TerminateProcess(process.0, 1) };
            return Err(error);
        }
        // SAFETY: thread principal suspensa criada acima.
        if unsafe { ResumeThread(thread.0) } == u32::MAX {
            let error = last_error("ResumeThread");
            // SAFETY: handle válido.
            unsafe { TerminateJobObject(job.0, 1) };
            return Err(error);
        }
        drop(thread);

        // SAFETY: handles de pipe exclusivos, transferidos para File que passa a fechá-los.
        let (stdin, stdout, stderr) = unsafe {
            (
                File::from_raw_handle(stdin_parent.take() as RawHandle),
                File::from_raw_handle(stdout_parent.take() as RawHandle),
                File::from_raw_handle(stderr_parent.take() as RawHandle),
            )
        };
        Ok((
            Process { process, job },
            Box::new(stdin),
            Box::new(stdout),
            Box::new(stderr),
        ))
    }

    impl Process {
        pub fn try_wait(&mut self) -> Result<Option<i32>, String> {
            // SAFETY: handle de processo válido.
            if unsafe { WaitForSingleObject(self.process.0, 0) } != WAIT_OBJECT_0 {
                return Ok(None);
            }
            let mut code = 0u32;
            // SAFETY: handle válido e ponteiro de saída válido.
            if unsafe { GetExitCodeProcess(self.process.0, &mut code) } == 0 {
                return Err(last_error("GetExitCodeProcess"));
            }
            Ok(Some(code as i32))
        }

        pub fn kill(&mut self) {
            // SAFETY: handle de job válido; encerra o worker e qualquer descendente.
            unsafe { TerminateJobObject(self.job.0, 1) };
        }

        pub fn peak_memory(&self) -> Option<u64> {
            // SAFETY: struct POD; a API preenche até JOB_INFO_LEN bytes.
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
            // SAFETY: ponteiro e tamanho correspondem à classe consultada.
            let ok = unsafe {
                QueryInformationJobObject(
                    self.job.0,
                    JobObjectExtendedLimitInformation,
                    (&raw mut info).cast(),
                    JOB_INFO_LEN,
                    std::ptr::null_mut(),
                )
            };
            (ok != 0).then_some(info.PeakProcessMemoryUsed as u64)
        }
    }
}

#[cfg(not(windows))]
mod imp {
    //! shortcut: fora do Windows não há contenção; o produto é só para Windows (ADR-002).
    use std::path::Path;
    use std::process::{Child, Command, Stdio};

    use super::{Launch, Spawned};

    pub struct Process(Child);

    pub fn scratch_dir(_profile: &str) -> Result<std::path::PathBuf, String> {
        Ok(std::env::temp_dir())
    }

    pub fn remove_profile(_profile: &str) -> Result<(), String> {
        Ok(())
    }

    pub fn spawn(launch: &Launch) -> Result<Spawned, String> {
        let mut child = Command::new(launch.exe)
            .args(launch.args)
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("processo não iniciou: {}", e.kind()))?;
        let stdin = child.stdin.take().expect("stdin configurado");
        let stdout = child.stdout.take().expect("stdout configurado");
        let stderr = child.stderr.take().expect("stderr configurado");
        Ok((
            Process(child),
            Box::new(stdin),
            Box::new(stdout),
            Box::new(stderr),
        ))
    }

    impl Process {
        pub fn try_wait(&mut self) -> Result<Option<i32>, String> {
            self.0
                .try_wait()
                .map(|s| s.map(|s| s.code().unwrap_or(-1)))
                .map_err(|e| e.to_string())
        }
        pub fn kill(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
        pub fn peak_memory(&self) -> Option<u64> {
            None
        }
    }
}
