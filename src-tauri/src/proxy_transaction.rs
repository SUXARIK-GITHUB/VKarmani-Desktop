use super::*;

#[cfg(all(windows, feature = "proxy-recovery-trial"))]
mod trial;
#[cfg(all(windows, feature = "proxy-recovery-trial"))]
pub(crate) use trial::proxy_recovery_entry;

const JOURNAL_FILE: &str = "system-proxy-ownership-v2.dpapi";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct ProxySettings {
    pub(crate) flags: u32,
    pub(crate) server: String,
    pub(crate) bypass: String,
    pub(crate) pac: String,
}
impl ProxySettings {
    fn restorable(&self) -> bool {
        self.flags <= 15
            && [&self.server, &self.bypass, &self.pac].iter().all(|text| {
                !text.contains('\0') && text.len() <= 65536 && text.encode_utf16().count() < 32768
            })
    }

    // Alternate bypass/PAC values on an enabled local endpoint do not turn
    // a dead listener into a usable recovery snapshot. Parsing is local.
    fn points_to_runtime(&self) -> bool {
        self.flags & 2 != 0
            && self.server.split(';').any(|entry| {
                let endpoint = entry.split_once('=').map_or(entry, |(_, host)| host).trim();
                let host = endpoint
                    .split_once("://")
                    .map_or(endpoint, |(_, host)| host);
                reqwest::Url::parse(&format!("http://{host}")).is_ok_and(|url| {
                    matches!(url.port(), Some(HTTP_PORT | SOCKS_PORT | XRAY_API_PORT))
                        && matches!(
                            url.host_str(),
                            Some("127.0.0.1" | "[::1]" | "localhost" | "localhost.")
                        )
                })
            })
    }

    fn owned_target() -> Self {
        Self {
            flags: 3,
            server: format!("http=127.0.0.1:{HTTP_PORT};https=127.0.0.1:{HTTP_PORT}"),
            bypass: PROXY_BYPASS.into(),
            pac: String::new(),
        }
    }
    fn legacy_target() -> Self {
        Self {
            bypass: "<local>".into(),
            ..Self::owned_target()
        }
    }
    fn can_rollback_partial(&self, original: &Self, target: &Self) -> bool {
        (self.flags == original.flags || self.flags == target.flags)
            && (self.server == original.server || self.server == target.server)
            && (self.bypass == original.bypass || self.bypass == target.bypass)
            && (self.pac == original.pac || self.pac == target.pac)
    }
    pub(crate) fn status(&self) -> ProxyStatus {
        ProxyStatus {
            enabled: self.flags & 2 != 0,
            server: (!self.server.is_empty()).then(|| self.server.clone()),
            bypass: (!self.bypass.is_empty()).then(|| self.bypass.clone()),
            method: "wininet-api".into(),
            scope: "current-user".into(),
            checked_at: unix_now_string(),
            auto_config_url: (!self.pac.is_empty()).then(|| self.pac.clone()),
            auto_detect: self.flags & 8 != 0,
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct ProxyJournal {
    version: u8,
    #[serde(default)]
    owner_pid: u32,
    original: ProxySettings,
    target: ProxySettings,
    applied: bool,
    // No setter is authorized while awaiting READY or after cancellation.
    // Old v2 records had no such phase and remain recoverable.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    unarmed: bool,
    #[cfg(all(windows, feature = "proxy-recovery-trial"))]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    trial: Option<trial::Binding>,
}
trait ProxyBackend {
    fn read(&mut self) -> Result<ProxySettings, String>;
    fn write(&mut self, settings: &ProxySettings) -> Result<(), String>;
    fn notify(&mut self) -> Result<(), String>;
    fn save(&mut self, journal: &ProxyJournal) -> Result<(), String>;
    fn saved(&self) -> Result<Option<ProxyJournal>, String>;
    fn clear(&mut self) -> Result<(), String>;
    #[cfg(all(windows, feature = "proxy-recovery-trial"))]
    fn bind(&mut self, _journal: &mut ProxyJournal) -> Result<(), String> {
        Ok(())
    }
    #[cfg(all(windows, feature = "proxy-recovery-trial"))]
    fn arm(&mut self, _journal: &ProxyJournal) -> Result<(), String> {
        Ok(())
    }
    #[cfg(all(windows, feature = "proxy-recovery-trial"))]
    fn check(&self, _journal: &ProxyJournal) -> Result<(), String> {
        Ok(())
    }
}
fn require_journal(
    backend: &impl ProxyBackend,
    expected: Option<&ProxyJournal>,
) -> Result<(), String> {
    if backend.saved()?.as_ref() != expected {
        return Err("PROXY_OWNERSHIP_CHANGED: proxy journal changed".into());
    }
    Ok(())
}
fn restore_transaction(
    backend: &mut impl ProxyBackend,
    journal: &ProxyJournal,
) -> Result<Option<ProxySettings>, String> {
    restore_checked(backend, journal, false)
}
fn restore_checked(
    backend: &mut impl ProxyBackend,
    journal: &ProxyJournal,
    failed_setter: bool,
) -> Result<Option<ProxySettings>, String> {
    ensure_previous_owner_inactive(journal.owner_pid)?;
    require_journal(backend, Some(journal))?;
    let current = backend.read()?;
    let mut pending = journal.clone();
    if current != journal.original {
        // A mixture is attributable only to the setter that just failed.
        // A retained prepared record alone cannot prove field ownership.
        if journal.unarmed
            || (current != journal.target
                && (!failed_setter
                    || journal.applied
                    || !current.can_rollback_partial(&journal.original, &journal.target)))
        {
            return Err("PROXY_OWNERSHIP_CHANGED: Windows proxy изменён другим владельцем. Его настройки сохранены; backup оставлен для проверки.".into());
        }
        if journal.applied {
            require_journal(backend, Some(journal))?;
            pending.applied = false;
            if let Err(error) = backend.save(&pending) {
                // An unchanged durable v2 snapshot also suffices on a full
                // disk. Never substitute a missing or superseded record.
                pending = match backend.saved()? {
                    Some(saved) if saved == *journal || saved == pending => saved,
                    _ => return Err(error),
                };
            }
        }
        require_journal(backend, Some(&pending))?;
        if backend.read()? != current {
            return Err("PROXY_OWNERSHIP_CHANGED: restore cancelled before write".into());
        }
        backend.write(&journal.original)?;
    }
    // An earlier attempt may have restored every value but failed either
    // notification. The durable record remains authoritative until both pass.
    backend.notify()?;
    let restored = backend.read()?;
    if restored != journal.original {
        return Err(
            "PROXY_RESTORE_FAILED: исходные WinINet настройки не подтверждены; backup сохранён."
                .into(),
        );
    }
    require_journal(backend, Some(&pending))?;
    backend.clear()?;
    Ok(Some(restored))
}

fn claim_journal(
    backend: &mut impl ProxyBackend,
    journal: &mut ProxyJournal,
    previous: Option<&ProxyJournal>,
) -> Result<(), String> {
    journal.owner_pid = std::process::id();
    #[cfg(all(windows, feature = "proxy-recovery-trial"))]
    backend.bind(journal)?;
    require_journal(backend, previous)?;
    if previous != Some(journal) {
        backend.save(journal)?;
    }
    require_journal(backend, Some(journal))
}

fn check_activation(
    backend: &mut impl ProxyBackend,
    journal: &ProxyJournal,
    expected: &ProxySettings,
) -> Result<(), String> {
    require_journal(backend, Some(journal))?;
    #[cfg(all(windows, feature = "proxy-recovery-trial"))]
    backend.check(journal)?;
    if backend.read()? != *expected {
        return Err("PROXY_OWNERSHIP_CHANGED: activation cancelled".into());
    }
    Ok(())
}

fn prepare_activation(
    backend: &mut impl ProxyBackend,
    journal: &mut ProxyJournal,
) -> Result<(), String> {
    #[cfg(all(windows, feature = "proxy-recovery-trial"))]
    backend.arm(journal)?;
    check_activation(backend, journal, &journal.original)?;
    #[cfg(all(windows, feature = "proxy-recovery-trial"))]
    {
        // READY alone cannot authorize rollback. Publish intent only after
        // verifying the unchanged baseline and the live observer, then
        // check both again immediately before the first setter.
        let intent = ProxyJournal {
            unarmed: false,
            ..journal.clone()
        };
        backend.save(&intent)?;
        *journal = intent;
        check_activation(backend, journal, &journal.original)?;
    }
    Ok(())
}

fn enable_transaction(
    backend: &mut impl ProxyBackend,
    previous: Option<ProxyJournal>,
) -> Result<ProxyJournal, String> {
    if let Some(journal) = previous {
        ensure_previous_owner_inactive(journal.owner_pid)?;
        if journal.version != 2 {
            return Err("Неподдерживаемый proxy journal".into());
        }
        if journal.applied
            && !journal.unarmed
            && journal.target == ProxySettings::owned_target()
            && backend.read()? == journal.target
        {
            let mut resumed = journal.clone();
            claim_journal(backend, &mut resumed, Some(&journal))?;
            #[cfg(all(windows, feature = "proxy-recovery-trial"))]
            backend.arm(&resumed)?;
            check_activation(backend, &resumed, &resumed.target)?;
            return Ok(resumed);
        }
        restore_transaction(backend, &journal)?;
    }
    let original = backend.read()?;
    if !original.restorable() {
        return Err("PROXY_SNAPSHOT_UNRESTORABLE".into());
    }
    let target = ProxySettings::owned_target();
    // A loopback endpoint alone is not proof that this instance owns it.
    if original.points_to_runtime() {
        return Err(
            "PROXY_UNKNOWN_OWNER: loopback proxy уже установлен без journal владельца.".into(),
        );
    }
    let mut journal = ProxyJournal {
        version: 2,
        owner_pid: std::process::id(),
        original,
        target,
        applied: false,
        unarmed: cfg!(all(windows, feature = "proxy-recovery-trial")),
        #[cfg(all(windows, feature = "proxy-recovery-trial"))]
        trial: None,
    };
    claim_journal(backend, &mut journal, None)?;
    if let Err(error) = prepare_activation(backend, &mut journal) {
        // No setter was called. Do not authorize a future rollback if another
        // application later selects the same endpoint.
        let unchanged = backend.read().ok().as_ref() == Some(&journal.original);
        require_journal(backend, Some(&journal))?;
        if unchanged {
            backend.clear()?;
        } else if !journal.unarmed {
            journal.unarmed = true;
            backend.save(&journal)?;
        }
        return Err(error);
    }
    let write = backend.write(&journal.target);
    let partial = write.is_err();
    let result = write.and_then(|_| {
        backend.notify()?;
        check_activation(backend, &journal, &journal.target)?;
        let committed = ProxyJournal {
            applied: true,
            ..journal.clone()
        };
        backend.save(&committed)?;
        journal = committed;
        check_activation(backend, &journal, &journal.target)
    });
    if let Err(error) = result {
        let rollback = restore_checked(backend, &journal, partial);
        return Err(match rollback {
            Ok(_) => format!("Proxy setup failed; original settings restored: {error}"),
            Err(_) => {
                "PROXY_ROLLBACK_FAILED: backup сохранён, восстановление не подтверждено.".into()
            }
        });
    }
    Ok(journal)
}

fn enable_ready_transaction(
    backend: &mut impl ProxyBackend,
    previous: Option<ProxyJournal>,
    confirm_runtime: impl FnOnce() -> Result<(), String>,
) -> Result<ProxyJournal, String> {
    let journal = enable_transaction(backend, previous)?;
    if let Err(error) =
        confirm_runtime().and_then(|_| check_activation(backend, &journal, &journal.target))
    {
        return match restore_transaction(backend, &journal) {
            Ok(_) => Err(error),
            Err(cleanup) => Err(format!("PROXY_CLEANUP_INCOMPLETE: {error}; {cleanup}")),
        };
    }
    Ok(journal)
}

#[cfg(target_os = "windows")]
pub(crate) fn read_wininet_settings() -> Result<ProxySettings, String> {
    use windows_sys::Win32::Networking::WinInet::*;
    let mut options = [
        INTERNET_PER_CONN_FLAGS,
        INTERNET_PER_CONN_PROXY_SERVER,
        INTERNET_PER_CONN_PROXY_BYPASS,
        INTERNET_PER_CONN_AUTOCONFIG_URL,
    ]
    .map(|dw_option| INTERNET_PER_CONN_OPTIONW {
        dwOption: dw_option,
        Value: INTERNET_PER_CONN_OPTIONW_0 {
            pszValue: null_mut(),
        },
    });
    let mut list = INTERNET_PER_CONN_OPTION_LISTW {
        dwSize: std::mem::size_of::<INTERNET_PER_CONN_OPTION_LISTW>() as u32,
        pszConnection: null_mut(),
        dwOptionCount: options.len() as u32,
        dwOptionError: 0,
        pOptions: options.as_mut_ptr(),
    };
    let mut bytes = std::mem::size_of_val(&list) as u32;
    let ok = unsafe {
        InternetQueryOptionW(
            null(),
            INTERNET_OPTION_PER_CONNECTION_OPTION,
            &mut list as *mut _ as *mut _,
            &mut bytes,
        )
    };
    // Query allocates each string with GlobalAlloc, including on a partial
    // query. Free every returned pointer after copying, even on an error.
    let copy = |pointer: *mut u16| -> Result<String, String> {
        if pointer.is_null() {
            return Ok(String::new());
        }
        let result = (|| {
            let mut chars = Vec::new();
            for index in 0..32768 {
                let character = unsafe { *pointer.add(index) };
                if character == 0 {
                    return String::from_utf16(&chars)
                        .map_err(|_| "Некорректный WinINet UTF-16".into());
                }
                chars.push(character);
            }
            Err("WinINet строка превышает лимит".into())
        })();
        unsafe {
            GlobalFree(pointer as *mut _);
        }
        result
    };
    let server = copy(unsafe { options[1].Value.pszValue });
    let bypass = copy(unsafe { options[2].Value.pszValue });
    let pac = copy(unsafe { options[3].Value.pszValue });
    if ok == 0 {
        return Err("Не удалось прочитать WinINet proxy/PAC/autodetect snapshot.".into());
    }
    Ok(ProxySettings {
        flags: unsafe { options[0].Value.dwValue },
        server: server?,
        bypass: bypass?,
        pac: pac?,
    })
}
#[cfg(target_os = "windows")]
fn write_wininet_settings(settings: &ProxySettings) -> Result<(), String> {
    use windows_sys::Win32::Networking::WinInet::*;
    let wide = |text: &str| -> Result<Vec<u16>, String> {
        if text.contains('\0') || text.len() > 65536 {
            return Err("Некорректная WinINet настройка".into());
        }
        Ok(text.encode_utf16().chain(Some(0)).collect())
    };
    let mut server = wide(&settings.server)?;
    let mut bypass = wide(&settings.bypass)?;
    let mut pac = wide(&settings.pac)?;
    let mut options = [
        INTERNET_PER_CONN_OPTIONW {
            dwOption: INTERNET_PER_CONN_FLAGS,
            Value: INTERNET_PER_CONN_OPTIONW_0 {
                dwValue: settings.flags,
            },
        },
        INTERNET_PER_CONN_OPTIONW {
            dwOption: INTERNET_PER_CONN_PROXY_SERVER,
            Value: INTERNET_PER_CONN_OPTIONW_0 {
                pszValue: server.as_mut_ptr(),
            },
        },
        INTERNET_PER_CONN_OPTIONW {
            dwOption: INTERNET_PER_CONN_PROXY_BYPASS,
            Value: INTERNET_PER_CONN_OPTIONW_0 {
                pszValue: bypass.as_mut_ptr(),
            },
        },
        INTERNET_PER_CONN_OPTIONW {
            dwOption: INTERNET_PER_CONN_AUTOCONFIG_URL,
            Value: INTERNET_PER_CONN_OPTIONW_0 {
                pszValue: pac.as_mut_ptr(),
            },
        },
    ];
    let list = INTERNET_PER_CONN_OPTION_LISTW {
        dwSize: std::mem::size_of::<INTERNET_PER_CONN_OPTION_LISTW>() as u32,
        pszConnection: null_mut(),
        dwOptionCount: options.len() as u32,
        dwOptionError: 0,
        pOptions: options.as_mut_ptr(),
    };
    if unsafe {
        InternetSetOptionW(
            null(),
            INTERNET_OPTION_PER_CONNECTION_OPTION,
            &list as *const _ as *const _,
            std::mem::size_of_val(&list) as u32,
        )
    } == 0
    {
        return Err("WinINet отклонил изменение proxy/PAC/autodetect.".into());
    }
    Ok(())
}
#[cfg(target_os = "windows")]
fn notify_wininet() -> Result<(), String> {
    use windows_sys::Win32::Networking::WinInet::*;
    notify_clients(|option| unsafe { InternetSetOptionW(null(), option, null(), 0) != 0 })
}
#[cfg(any(windows, test))]
fn notify_clients(mut send: impl FnMut(u32) -> bool) -> Result<(), String> {
    use windows_sys::Win32::Networking::WinInet::{
        INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED,
    };
    let changed = send(INTERNET_OPTION_SETTINGS_CHANGED);
    let refreshed = send(INTERNET_OPTION_REFRESH);
    if !changed || !refreshed {
        return Err("WinINet refresh не подтверждён.".into());
    }
    Ok(())
}
#[cfg(not(target_os = "windows"))]
fn notify_wininet() -> Result<(), String> {
    Err("Windows WinINet недоступен".into())
}
#[cfg(not(target_os = "windows"))]
pub(crate) fn read_wininet_settings() -> Result<ProxySettings, String> {
    Err("Windows WinINet недоступен".into())
}

struct NativeProxyBackend<'a> {
    path: &'a Path,
}
fn journal_path(app: &AppHandle) -> Result<PathBuf, String> {
    Ok(application_data_root(app)
        .map_err(|_| "Нет proxy journal каталога".to_string())?
        .join(JOURNAL_FILE))
}
fn load_journal(app: &AppHandle) -> Result<Option<ProxyJournal>, String> {
    load_journal_at(&journal_path(app)?)
}
fn load_journal_at(path: &Path) -> Result<Option<ProxyJournal>, String> {
    let journal = read_journal_at(path)?;
    if let Some(record) = &journal {
        ensure_previous_owner_inactive(record.owner_pid)?;
    }
    Ok(journal)
}
fn read_journal_at(path: &Path) -> Result<Option<ProxyJournal>, String> {
    let Some(payload) = crate::compat_storage::read_state_file(path, 256 * 1024)
        .map_err(|error| format!("PROXY_JOURNAL_READ_FAILED: original preserved: {error}"))?
    else {
        return Ok(None);
    };
    let journal: ProxyJournal = serde_json::from_str(&decrypt_access_key(&payload)?)
        .map_err(|_| "Proxy journal повреждён".to_string())?;
    if journal.version != 2 {
        return Err("Неподдерживаемый proxy journal".into());
    }
    #[cfg(all(windows, feature = "proxy-recovery-trial"))]
    if journal
        .trial
        .as_ref()
        .is_some_and(|binding| !binding.valid())
    {
        return Err("PROXY_RECOVERY_IDENTITY_INVALID".into());
    }
    if (journal.target != ProxySettings::owned_target()
        && journal.target != ProxySettings::legacy_target())
        || !journal.original.restorable()
        || journal.owner_pid == 0
        || (journal.applied && journal.unarmed)
    {
        return Err("Proxy journal содержит неверную структуру".into());
    }
    Ok(Some(journal))
}
impl ProxyBackend for NativeProxyBackend<'_> {
    #[cfg(all(windows, feature = "proxy-recovery-trial"))]
    fn bind(&mut self, journal: &mut ProxyJournal) -> Result<(), String> {
        journal.trial = Some(trial::binding(self.path, journal)?);
        Ok(())
    }
    #[cfg(all(windows, feature = "proxy-recovery-trial"))]
    fn arm(&mut self, journal: &ProxyJournal) -> Result<(), String> {
        trial::arm(journal)
    }
    #[cfg(all(windows, feature = "proxy-recovery-trial"))]
    fn check(&self, journal: &ProxyJournal) -> Result<(), String> {
        trial::check(journal)
    }
    fn saved(&self) -> Result<Option<ProxyJournal>, String> {
        load_journal_at(self.path)
    }
    fn notify(&mut self) -> Result<(), String> {
        notify_wininet()
    }
    fn read(&mut self) -> Result<ProxySettings, String> {
        read_wininet_settings()
    }
    fn write(&mut self, settings: &ProxySettings) -> Result<(), String> {
        #[cfg(target_os = "windows")]
        {
            write_wininet_settings(settings)
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = settings;
            Err("Windows WinINet недоступен".into())
        }
    }
    fn save(&mut self, journal: &ProxyJournal) -> Result<(), String> {
        let plaintext = serde_json::to_string(journal)
            .map_err(|_| "Proxy journal serialization failed".to_string())?;
        if plaintext.len() > 128 * 1024 {
            return Err("Proxy journal превышает лимит".into());
        }
        atomic_write_text(self.path, &encrypt_access_key(&plaintext)?, "Proxy journal")
    }
    fn clear(&mut self) -> Result<(), String> {
        let _parents = lock_runtime_parent_paths(self.path)?;
        fs::remove_file(self.path)
            .map_err(|_| "Не удалось удалить завершённый proxy journal".to_string())
    }
}
// A successor can start while an earlier process is still cleaning up.
// One kernel mutex covers the whole journal + WinINet operation, including
// a trial observer's crash path. Always reread after an abandoned lock.
#[cfg(windows)]
fn proxy_lock(path: &Path) -> Result<impl Drop, String> {
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use windows_sys::Win32::{
        Foundation::{WAIT_ABANDONED, WAIT_OBJECT_0},
        System::Threading::*,
    };
    struct Lock(OwnedHandle, std::marker::PhantomData<*mut ()>);
    impl Drop for Lock {
        fn drop(&mut self) {
            unsafe { ReleaseMutex(self.0.as_raw_handle()) };
        }
    }
    let id = sha256_hex_bytes(path.to_string_lossy().to_lowercase().as_bytes());
    let name: Vec<_> = format!("Global\\VKarmani.Proxy.v2.{id}\0")
        .encode_utf16()
        .collect();
    let raw = unsafe { CreateMutexW(null(), 0, name.as_ptr()) };
    if raw.is_null() {
        return Err("PROXY_LOCK_UNAVAILABLE".into());
    }
    let handle = unsafe { OwnedHandle::from_raw_handle(raw) };
    match unsafe { WaitForSingleObject(raw, 6000) } {
        WAIT_OBJECT_0 | WAIT_ABANDONED => Ok(Lock(handle, std::marker::PhantomData)),
        _ => Err("PROXY_LOCK_UNAVAILABLE".into()),
    }
}
// Refresh never writes proxy settings, clears the journal or restores DIRECT.
fn refresh_checked(
    mut journal: impl FnMut() -> Result<Option<ProxyJournal>, String>,
    mut settings: impl FnMut() -> Result<ProxySettings, String>,
    notify: impl FnOnce() -> Result<(), String>,
) -> Result<ProxyStatus, String> {
    let owned = journal()?.ok_or("PROXY_UNKNOWN_OWNER")?;
    if owned.owner_pid != std::process::id()
        || !owned.applied
        || owned.unarmed
        || owned.target != ProxySettings::owned_target()
        || settings()? != owned.target
    {
        return Err("PROXY_OWNERSHIP_CHANGED".into());
    }
    notify()?;
    if settings()? != owned.target || journal()?.as_ref() != Some(&owned) {
        return Err("PROXY_OWNERSHIP_CHANGED".into());
    }
    Ok(owned.target.status())
}

pub(crate) fn refresh_owned_windows_proxy(app: &AppHandle) -> Result<ProxyStatus, String> {
    #[cfg(windows)]
    let _lock = proxy_lock(&journal_path(app)?)?;
    refresh_checked(
        || {
            let journal = load_journal(app)?;
            #[cfg(all(windows, feature = "proxy-recovery-trial"))]
            if let Some(record) = &journal {
                trial::check(record)?;
            }
            Ok(journal)
        },
        read_wininet_settings,
        notify_wininet,
    )
}

pub(crate) fn enable_owned_windows_proxy(
    app: &AppHandle,
    confirm_runtime: impl FnOnce() -> Result<(), String>,
) -> Result<ProxyStatus, String> {
    let path = journal_path(app)?;
    #[cfg(windows)]
    let _lock = proxy_lock(&path)?;
    let mut backend = NativeProxyBackend { path: &path };
    let result = enable_ready_transaction(&mut backend, load_journal_at(&path)?, confirm_runtime);
    #[cfg(all(windows, feature = "proxy-recovery-trial"))]
    if result.is_err() {
        trial::after_failure(&path)?;
    }
    let journal = result?;
    Ok(journal.target.status())
}
pub(crate) fn restore_owned_windows_proxy(app: &AppHandle) -> Result<Option<ProxyStatus>, String> {
    let path = journal_path(app)?;
    #[cfg(windows)]
    let _lock = proxy_lock(&path)?;
    let result = load_journal_at(&path).and_then(|journal| match journal {
        Some(journal) => restore_transaction(&mut NativeProxyBackend { path: &path }, &journal),
        None => Ok(None),
    });
    #[cfg(all(windows, feature = "proxy-recovery-trial"))]
    if result.is_err() {
        trial::after_failure(&path)?;
    } else {
        trial::stop()?;
    }
    result.map(|value| value.map(|settings| settings.status()))
}
pub(crate) fn windows_proxy_ownership_state(app: &AppHandle) -> String {
    match load_journal(app) {
        Ok(None) => "none",
        Ok(Some(journal)) => match read_wininet_settings() {
            Ok(_) if journal.unarmed => "changed",
            Ok(current) if current == journal.target => {
                if journal.applied {
                    "owned"
                } else {
                    "prepared"
                }
            }
            Ok(current) if current == journal.original => "restored-pending-journal",
            Ok(_) => "changed",
            Err(_) => "unavailable",
        },
        Err(_) => "corrupt",
    }
    .into()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn lan_bypass_uses_only_local_names_and_the_exact_private_wildcards() {
        let target = ProxySettings::owned_target();
        let patterns: Vec<_> = target.bypass.split(';').collect();
        for prefix in [
            "<local>",
            "localhost",
            "127.*",
            "10.*",
            "192.168.*",
            "169.254.*",
        ] {
            assert!(patterns.contains(&prefix));
        }
        for second in 0..=255 {
            assert_eq!(
                patterns.contains(&format!("172.{second}.*").as_str()),
                (16..=31).contains(&second)
            );
        }
        assert_eq!(patterns.len(), 22);
        assert!(!patterns.iter().any(|pattern| pattern.contains('/')));
    }

    #[test]
    fn legacy_proxy_target_migrates_and_preserves_original_pac_and_bypass() {
        let mut fake = backend();
        let original = fake.current.clone();
        let journal = ProxyJournal {
            version: 2,
            owner_pid: std::process::id(),
            original: original.clone(),
            target: ProxySettings::legacy_target(),
            applied: true,
            unarmed: false,
            #[cfg(all(windows, feature = "proxy-recovery-trial"))]
            trial: None,
        };
        fake.current = journal.target.clone();
        fake.journal = Some(journal.clone());
        let migrated = enable_transaction(&mut fake, Some(journal)).unwrap();
        assert_eq!(migrated.target, ProxySettings::owned_target());
        assert_eq!(migrated.original, original);
        restore_transaction(&mut fake, &migrated).unwrap();
        assert_eq!(fake.current, original);
        assert!(fake.journal.is_none());

        fake.current = ProxySettings::legacy_target();
        assert!(enable_transaction(&mut fake, None)
            .unwrap_err()
            .starts_with("PROXY_UNKNOWN_OWNER"));
    }
    #[test]
    fn losing_runtime_during_activation_restores_original_pac_and_clears_journal() {
        let mut fake = backend();
        let original = fake.current.clone();
        let error =
            enable_ready_transaction(&mut fake, None, || Err("PROXY_RUNTIME_EXITED".into()))
                .unwrap_err();
        assert_eq!(error, "PROXY_RUNTIME_EXITED");
        assert_eq!(fake.current, original);
        assert!(fake.journal.is_none());
    }
    #[test]
    #[cfg(windows)]
    fn proxy_journal_missing_locked_corrupt_and_oversize_stay_distinct() {
        use std::os::windows::fs::OpenOptionsExt;
        let root = std::env::temp_dir().join(format!(
            "vkarmani-proxy-errors-{}",
            crate::compat_storage::durable::random_state_id().unwrap()
        ));
        fs::create_dir(&root).unwrap();
        let path = root.join("journal.dpapi");
        assert!(load_journal_at(&path).unwrap().is_none());
        let journal = ProxyJournal {
            version: 2,
            owner_pid: std::process::id(),
            original: backend().current,
            target: ProxySettings::owned_target(),
            applied: true,
            unarmed: false,
            #[cfg(all(windows, feature = "proxy-recovery-trial"))]
            trial: None,
        };
        let encrypted = encrypt_access_key(&serde_json::to_string(&journal).unwrap()).unwrap();
        fs::write(&path, &encrypted).unwrap();
        assert_eq!(
            load_journal_at(&path).unwrap().unwrap().original,
            journal.original
        );
        let locked = OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&path)
            .unwrap();
        assert!(load_journal_at(&path)
            .unwrap_err()
            .starts_with("PROXY_JOURNAL_READ_FAILED"));
        drop(locked);
        assert_eq!(fs::read_to_string(&path).unwrap(), encrypted);
        for invalid in [
            String::new(),
            "not-dpapi".into(),
            "x".repeat(256 * 1024 + 1),
        ] {
            fs::write(&path, &invalid).unwrap();
            assert!(load_journal_at(&path).is_err());
            assert_eq!(fs::read_to_string(&path).unwrap(), invalid);
        }
        fs::remove_file(path).unwrap();
        fs::remove_dir(root).unwrap();
    }
    #[test]
    #[cfg(windows)]
    fn proxy_journal_reader_rejects_links_without_treating_them_as_absent() {
        let root = std::env::temp_dir().join(format!(
            "vkarmani-proxy-reader-{}",
            crate::compat_storage::durable::random_state_id().unwrap()
        ));
        fs::create_dir(&root).unwrap();
        let original = root.join("original.dpapi");
        let linked = root.join("system-proxy-ownership-v2.dpapi");
        let journal = ProxyJournal {
            version: 2,
            owner_pid: std::process::id(),
            original: backend().current,
            target: ProxySettings::owned_target(),
            applied: true,
            unarmed: false,
            #[cfg(all(windows, feature = "proxy-recovery-trial"))]
            trial: None,
        };
        let encrypted = encrypt_access_key(&serde_json::to_string(&journal).unwrap()).unwrap();
        fs::write(&original, &encrypted).unwrap();
        fs::hard_link(&original, &linked).unwrap();
        let result = load_journal_at(&linked);
        let actual = fs::read_to_string(&original).unwrap();
        fs::remove_file(linked).unwrap();
        fs::remove_file(original).unwrap();
        fs::remove_dir(root).unwrap();
        assert!(
            result.is_err(),
            "linked journal must not become trusted or absent"
        );
        assert_eq!(actual, encrypted);
    }
    struct Fake {
        current: ProxySettings,
        journal: Option<ProxyJournal>,
        notifications: usize,
        fail_notify: bool,
        changed_while_saving: Option<ProxySettings>,
        #[cfg(all(windows, feature = "proxy-recovery-trial"))]
        observer_lost_at: Option<usize>,
        #[cfg(all(windows, feature = "proxy-recovery-trial"))]
        foreign_before_ready: bool,
        reads: usize,
        fail_read: Option<usize>,
        writes: usize,
        fail_write: Option<usize>,
        fail_save: bool,
    }
    impl ProxyBackend for Fake {
        #[cfg(all(windows, feature = "proxy-recovery-trial"))]
        fn arm(&mut self, journal: &ProxyJournal) -> Result<(), String> {
            if self.foreign_before_ready {
                assert!(self.journal.as_ref().unwrap().unarmed);
                self.current = journal.target.clone();
            }
            Ok(())
        }
        #[cfg(all(windows, feature = "proxy-recovery-trial"))]
        fn check(&self, _: &ProxyJournal) -> Result<(), String> {
            if self.observer_lost_at == Some(self.writes) {
                return Err("PROXY_RECOVERY_NOT_READY".into());
            }
            Ok(())
        }
        fn read(&mut self) -> Result<ProxySettings, String> {
            self.reads += 1;
            if self.fail_read == Some(self.reads) {
                return Err("injected WinINet query failure".into());
            }
            Ok(self.current.clone())
        }
        fn write(&mut self, settings: &ProxySettings) -> Result<(), String> {
            self.writes += 1;
            if self.fail_write == Some(self.writes) {
                self.current.server = settings.server.clone();
                return Err("injected partial write".into());
            }
            self.current = settings.clone();
            Ok(())
        }
        fn saved(&self) -> Result<Option<ProxyJournal>, String> {
            Ok(self.journal.clone())
        }
        fn save(&mut self, journal: &ProxyJournal) -> Result<(), String> {
            if self.fail_save {
                return Err("injected disk failure".into());
            }
            self.journal = Some(journal.clone());
            if let Some(changed) = self.changed_while_saving.take() {
                self.current = changed;
            }
            Ok(())
        }
        fn clear(&mut self) -> Result<(), String> {
            self.journal = None;
            Ok(())
        }
        fn notify(&mut self) -> Result<(), String> {
            self.notifications += 1;
            if self.fail_notify {
                return Err("injected notification failure".into());
            }
            Ok(())
        }
    }
    fn backend() -> Fake {
        Fake {
            current: ProxySettings {
                flags: 13,
                server: "user.example:8080".into(),
                bypass: "intranet;<local>".into(),
                pac: "https://pac.example/config.pac".into(),
            },
            journal: None,
            notifications: 0,
            fail_notify: false,
            changed_while_saving: None,
            #[cfg(all(windows, feature = "proxy-recovery-trial"))]
            observer_lost_at: None,
            #[cfg(all(windows, feature = "proxy-recovery-trial"))]
            foreign_before_ready: false,
            reads: 0,
            fail_read: None,
            writes: 0,
            fail_write: None,
            fail_save: false,
        }
    }
    #[test]
    fn foreign_bypass_or_pac_cannot_make_a_runtime_endpoint_a_safe_baseline() {
        let mut fake = backend();
        fake.current.flags |= 2;
        for endpoint in [
            format!("http=127.0.0.1:{HTTP_PORT}"),
            format!("https=http://LOCALHOST:{HTTP_PORT}"),
            format!("socks=[::1]:{SOCKS_PORT}"),
        ] {
            fake.current.server = endpoint;
            assert!(enable_transaction(&mut fake, None)
                .unwrap_err()
                .starts_with("PROXY_UNKNOWN_OWNER"));
            assert_eq!(fake.writes, 0);
            assert!(fake.journal.is_none());
        }
    }

    #[test]
    fn notification_failure_never_suppresses_the_other_option() {
        for reject in [Some(39), Some(37), None] {
            let mut sent = Vec::new();
            let result = notify_clients(|option| {
                sent.push(option);
                Some(option) != reject
            });
            assert_eq!(sent, [39, 37]);
            assert_eq!(result.is_err(), reject.is_some());
        }
    }

    #[test]
    fn failed_prepare_may_only_use_the_same_unmodified_record() {
        for replaced in [false, true] {
            let mut fake = backend();
            let owned = enable_transaction(&mut fake, None).unwrap();
            fake.fail_save = true;
            if replaced {
                fake.journal.as_mut().unwrap().original.pac.clear();
            }
            let saved = fake.journal.clone();
            let result = restore_transaction(&mut fake, &owned);
            if replaced {
                assert!(result.is_err());
                assert_eq!(fake.journal, saved);
                assert_eq!(fake.current, owned.target);
                assert_eq!(fake.writes, 1);
            } else {
                assert_eq!(result.unwrap(), Some(owned.original));
                assert!(fake.journal.is_none());
            }
        }
    }

    #[test]
    #[cfg(all(windows, feature = "proxy-recovery-trial"))]
    fn lost_observer_blocks_mutation_or_rolls_back_before_success() {
        for writes in [0, 1] {
            let mut fake = backend();
            let original = fake.current.clone();
            fake.observer_lost_at = Some(writes);
            assert!(enable_ready_transaction(&mut fake, None, || panic!("not ready")).is_err());
            assert_eq!(fake.current, original);
            assert_eq!(fake.writes, writes * 2);
            assert!(fake.journal.is_none());
        }
    }

    #[test]
    #[cfg(all(windows, feature = "proxy-recovery-trial"))]
    fn matching_foreign_target_before_ready_is_not_our_write() {
        let mut fake = backend();
        fake.foreign_before_ready = true;
        assert!(enable_transaction(&mut fake, None).is_err());
        let preflight = fake.journal.clone().unwrap();
        assert!(preflight.unarmed);
        assert_eq!(fake.current, preflight.target);
        assert!(restore_transaction(&mut fake, &preflight).is_err());
        assert_eq!(fake.current, preflight.target);
        assert_eq!(fake.journal, Some(preflight));
        assert_eq!(fake.writes, 0);
        assert_eq!(fake.notifications, 0);
    }

    #[test]
    fn cancelled_attempt_never_authorizes_a_later_matching_proxy() {
        let mut fake = backend();
        let mut foreign = fake.current.clone();
        foreign.server = "other.example:9000".into();
        fake.changed_while_saving = Some(foreign.clone());
        assert!(enable_transaction(&mut fake, None).is_err());
        assert_eq!(fake.current, foreign);
        let cancelled = fake.journal.clone().unwrap();
        assert!(cancelled.unarmed);
        fake.current = cancelled.target.clone();
        assert!(restore_transaction(&mut fake, &cancelled).is_err());
        assert_eq!(fake.current, cancelled.target);
        assert_eq!(fake.writes, 0);
        assert_eq!(fake.journal, Some(cancelled));
    }

    #[test]
    fn retry_after_failed_refresh_notifies_even_if_values_are_already_restored() {
        let mut fake = backend();
        let owned = enable_transaction(&mut fake, None).unwrap();
        fake.fail_notify = true;
        assert!(restore_transaction(&mut fake, &owned).is_err());
        assert_eq!(fake.current, owned.original);
        let pending = fake.journal.clone().unwrap();
        assert!(restore_transaction(&mut fake, &pending).is_err());
        assert_eq!(fake.journal.as_ref(), Some(&pending));
        fake.fail_notify = false;
        restore_transaction(&mut fake, &pending).unwrap();
        assert_eq!(fake.notifications, 4);
        assert_eq!(fake.writes, 2);
        assert!(fake.journal.is_none());
    }

    #[cfg(windows)]
    #[test]
    fn resuming_a_dead_owner_changes_the_durable_pid_before_success() {
        let mut fake = backend();
        let mut retired = enable_transaction(&mut fake, None).unwrap();
        retired.owner_pid = u32::MAX - 3;
        fake.journal = Some(retired.clone());
        let resumed = enable_transaction(&mut fake, Some(retired.clone())).unwrap();
        assert_eq!(resumed.owner_pid, std::process::id());
        assert_eq!(resumed.original, retired.original);
        assert_eq!(fake.journal.as_ref(), Some(&resumed));
        assert_eq!(fake.writes, 1);
    }

    #[test]
    fn activation_and_restore_recheck_proxy_after_journal_io() {
        for restoring in [false, true] {
            let mut fake = backend();
            let owned = restoring.then(|| enable_transaction(&mut fake, None).unwrap());
            let mut changed = fake.current.clone();
            changed.pac = "https://new.example/proxy.pac".into();
            let writes = fake.writes;
            fake.changed_while_saving = Some(changed.clone());
            if let Some(owned) = owned {
                assert!(restore_transaction(&mut fake, &owned).is_err());
            } else {
                assert!(enable_transaction(&mut fake, None).is_err());
            }
            assert_eq!(fake.current, changed);
            assert_eq!(fake.writes, writes);
        }
    }
    #[test]
    fn refresh_notifies_once_keeps_proxy_active_and_preserves_rollback() {
        let mut fake = backend();
        let original = fake.current.clone();
        let owned = enable_transaction(&mut fake, None).unwrap();
        let mut notifications = 0;
        let status = refresh_checked(
            || Ok(fake.journal.clone()),
            || Ok(fake.current.clone()),
            || {
                notifications += 1;
                assert_eq!(fake.current, owned.target);
                assert_eq!(fake.journal.as_ref(), Some(&owned));
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(notifications, 1);
        assert!(status.enabled);
        assert_eq!(fake.writes, 1);
        restore_transaction(&mut fake, &owned).unwrap();
        assert_eq!(fake.current, original);
        assert!(fake.journal.is_none());
    }
    #[test]
    fn refresh_rejects_missing_foreign_prepared_legacy_or_changed_proxy_before_notification() {
        let mut fake = backend();
        let owned = enable_transaction(&mut fake, None).unwrap();
        let mut foreign = owned.clone();
        foreign.owner_pid = 0;
        let mut prepared = owned.clone();
        prepared.applied = false;
        let mut legacy = owned.clone();
        legacy.target = ProxySettings::legacy_target();
        let mut changed = fake.current.clone();
        changed.pac = owned.original.pac.clone();
        for (journal, settings) in [
            (None, &fake.current),
            (Some(foreign), &fake.current),
            (Some(prepared), &fake.current),
            (Some(legacy.clone()), &legacy.target),
            (Some(owned), &changed),
        ] {
            assert!(refresh_checked(
                || Ok(journal.clone()),
                || Ok(settings.clone()),
                || panic!("invalid owner must not be notified")
            )
            .is_err());
        }
    }
    #[test]
    fn refresh_rejects_failed_notification_and_unconfirmed_readback() {
        let mut fake = backend();
        let owned = enable_transaction(&mut fake, None).unwrap();
        let failure = refresh_checked(
            || Ok(fake.journal.clone()),
            || Ok(fake.current.clone()),
            || Err("notification failed".into()),
        );
        assert_eq!(failure.unwrap_err(), "notification failed");
        let mut foreign = fake.current.clone();
        foreign.bypass.clear();
        let mut changed = owned.clone();
        changed.original.pac.clear();
        for (after_journal, after_settings) in [
            (None, Ok(fake.current.clone())),
            (Some(changed), Ok(fake.current.clone())),
            (Some(owned.clone()), Ok(foreign)),
            (Some(owned.clone()), Err("unavailable".into())),
        ] {
            let mut journals = [Some(owned.clone()), after_journal].into_iter();
            let mut settings = [Ok(fake.current.clone()), after_settings].into_iter();
            let mut notified = false;
            let result = refresh_checked(
                || Ok(journals.next().unwrap()),
                || settings.next().unwrap(),
                || {
                    notified = true;
                    Ok(())
                },
            );
            assert!(notified && result.is_err());
        }
        assert_eq!(fake.journal.as_ref(), Some(&owned));
        assert_eq!(fake.current, owned.target);
        restore_transaction(&mut fake, &owned).unwrap();
        assert_eq!(fake.current, owned.original);
    }
    #[test]
    fn failed_restore_observation_preserves_journal_before_and_after_write() {
        for failed_read in [1, 2, 3] {
            let mut fake = backend();
            let original = fake.current.clone();
            let journal = enable_transaction(&mut fake, None).unwrap();
            let writes = fake.writes;
            fake.fail_read = Some(fake.reads + failed_read);
            assert_eq!(
                restore_transaction(&mut fake, &journal).unwrap_err(),
                "injected WinINet query failure"
            );
            assert!(fake.journal.is_some());
            if failed_read < 3 {
                assert_eq!(fake.writes, writes);
                assert_eq!(fake.current, journal.target);
            } else {
                assert_eq!(fake.writes, writes + 1);
                assert_eq!(fake.current, original);
                assert!(!fake.journal.as_ref().unwrap().applied);
            }
            fake.fail_read = None;
            let retained = fake.journal.clone().unwrap();
            restore_transaction(&mut fake, &retained).unwrap();
            assert_eq!(fake.current, original);
            assert!(fake.journal.is_none());
        }
    }
    #[test]
    fn restores_original_proxy_pac_bypass_autodetect_and_is_idempotent() {
        let mut backend = backend();
        let original = backend.current.clone();
        let journal = enable_transaction(&mut backend, None).unwrap();
        assert_eq!(backend.current.flags, 3);
        assert!(backend.current.pac.is_empty());
        enable_transaction(&mut backend, Some(journal.clone())).unwrap();
        assert_eq!(backend.writes, 1);
        restore_transaction(&mut backend, &journal).unwrap();
        assert_eq!(backend.current, original);
        assert!(backend.journal.is_none());
    }
    #[test]
    fn setup_disk_and_partial_write_failures_preserve_or_restore_original() {
        let mut fake = backend();
        let original = fake.current.clone();
        fake.fail_save = true;
        assert!(enable_transaction(&mut fake, None).is_err());
        assert_eq!(fake.writes, 0);
        assert_eq!(fake.current, original);
        fake.fail_save = false;
        fake.fail_write = Some(1);
        assert!(enable_transaction(&mut fake, None).is_err());
        assert_eq!(fake.current, original);
        assert!(fake.journal.is_none());
    }
    #[test]
    fn changed_user_owner_is_never_overwritten_and_failed_restore_retains_journal() {
        let mut fake = backend();
        let journal = enable_transaction(&mut fake, None).unwrap();
        fake.current.server = "another-owner:8080".into();
        let foreign = fake.current.clone();
        assert!(restore_transaction(&mut fake, &journal)
            .unwrap_err()
            .starts_with("PROXY_OWNERSHIP_CHANGED"));
        assert_eq!(fake.current, foreign);
        assert!(fake.journal.is_some());
        fake.current = journal.target.clone();
        fake.fail_write = Some(fake.writes + 1);
        assert!(restore_transaction(&mut fake, &journal).is_err());
        assert!(fake.journal.is_some());
        let retry_journal = fake.journal.clone().unwrap();
        fake.fail_write = None;
        // A later process cannot attribute a mixed snapshot to the failed
        // setter. Retry only after the exact owned target is established.
        let mixed = fake.current.clone();
        assert!(restore_transaction(&mut fake, &retry_journal).is_err());
        assert_eq!(fake.current, mixed);
        assert!(fake.journal.is_some());
        fake.current = journal.target.clone();
        restore_transaction(&mut fake, &retry_journal).unwrap();
        assert!(fake.journal.is_none());
    }
    #[test]
    fn recovers_prepared_crash_record_and_rejects_unknown_loopback_owner() {
        let mut fake = backend();
        let original = fake.current.clone();
        let journal = ProxyJournal {
            version: 2,
            owner_pid: std::process::id(),
            original: original.clone(),
            target: ProxySettings::owned_target(),
            applied: false,
            unarmed: false,
            #[cfg(all(windows, feature = "proxy-recovery-trial"))]
            trial: None,
        };
        fake.current = journal.target.clone();
        fake.journal = Some(journal.clone());
        restore_transaction(&mut fake, &journal).unwrap();
        assert_eq!(fake.current, original);
        fake.current = ProxySettings::owned_target();
        assert!(enable_transaction(&mut fake, None)
            .unwrap_err()
            .starts_with("PROXY_UNKNOWN_OWNER"));
    }
    #[test]
    fn repeated_100_proxy_transactions_preserve_pac_and_leave_no_owned_journal() {
        let mut fake = backend();
        let original = fake.current.clone();
        for _ in 0..100 {
            let journal = enable_transaction(&mut fake, None).unwrap();
            restore_transaction(&mut fake, &journal).unwrap();
        }
        assert_eq!(fake.current, original);
        assert!(fake.journal.is_none());
        assert_eq!(fake.writes, 200);
        // Injected backend stress, not100 live Windows proxy writes.
    }
    #[test]
    fn rollback_guard_restores_on_drop_and_preserves_committed_runtime() {
        let mut fake = backend();
        let original = fake.current.clone();
        let journal = enable_transaction(&mut fake, None).unwrap();
        {
            let _rollback = FailedConnectRollback::new(|| {
                restore_transaction(&mut fake, &journal).unwrap();
            });
        }
        assert_eq!(fake.current, original);
        assert!(fake.journal.is_none());
        let mut fake = backend();
        let journal = enable_transaction(&mut fake, None).unwrap();
        // Preflight/unconfirmed-stop never arms this guard.
        assert_eq!(fake.current, journal.target);
        {
            let mut rollback = FailedConnectRollback::new(|| {
                restore_transaction(&mut fake, &journal).unwrap();
            });
            rollback.commit();
        }
        assert_eq!(fake.current, journal.target);
        assert!(fake.journal.is_some());
        restore_transaction(&mut fake, &journal).unwrap();
    }
    #[test]
    fn rollback_guard_retains_journal_on_foreign_change_or_partial_restore_failure() {
        for foreign_change in [true, false] {
            let mut fake = backend();
            let journal = enable_transaction(&mut fake, None).unwrap();
            if foreign_change {
                fake.current.server = "foreign-owner:8080".into();
            } else {
                fake.fail_write = Some(fake.writes + 1);
            }
            let before = fake.current.clone();
            let mut failure = None;
            {
                let _rollback = FailedConnectRollback::new(|| {
                    failure = restore_transaction(&mut fake, &journal).err();
                });
            }
            assert!(failure.is_some());
            assert!(fake.journal.is_some());
            if foreign_change {
                assert!(failure.unwrap().starts_with("PROXY_OWNERSHIP_CHANGED"));
                assert_eq!(fake.current, before);
            } else {
                assert!(fake.journal.as_ref().is_some_and(|saved| !saved.applied));
                fake.fail_write = None;
                let saved = fake.journal.clone().unwrap();
                let mixed = fake.current.clone();
                assert!(restore_transaction(&mut fake, &saved).is_err());
                assert_eq!(fake.current, mixed);
                assert!(fake.journal.is_some());
                fake.current = journal.target.clone();
                restore_transaction(&mut fake, &saved).unwrap();
                assert!(fake.journal.is_none());
                assert_eq!(fake.current, journal.original);
            }
        }
    }
    #[cfg(target_os = "windows")]
    #[test]
    fn native_wininet_snapshot_query_is_read_only_and_bounded() {
        let settings = read_wininet_settings();
        assert!(settings.is_ok(), "WinINet read-only query failed");
        let settings = settings.unwrap();
        assert!(settings.flags <= 15);
        assert!(
            settings.server.len() <= 131072
                && settings.bypass.len() <= 131072
                && settings.pac.len() <= 131072
        );
        // No settings mutation, serialization or secret-value output.
    }
}
