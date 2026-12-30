//! Opt-in Windows lab only. No listener, service, polling or path argument.
//! The parent alone supplies a generation on stdin and two unnamed inherited
//! events via STARTUPINFO. Never interpret an argument as a handle or PID.
use super::*;
use std::os::windows::{
    ffi::OsStringExt,
    io::{AsRawHandle, FromRawHandle, OwnedHandle},
};
use windows_sys::Win32::{
    Foundation::{FILETIME, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0, WAIT_TIMEOUT},
    Security::{
        GetTokenInformation, TokenSessionId, TokenStatistics, TOKEN_QUERY, TOKEN_STATISTICS,
    },
    System::{Com::CoTaskMemFree, Diagnostics::ToolHelp::*, Threading::*},
    UI::Shell::{FOLDERID_LocalAppData, SHGetKnownFolderPath},
};

const ARG: &str = "--proxy-recovery-trial";
const FAILED: &str = "PROXY_RECOVERY_NOT_READY";
const READY_MS: u32 = 5000;
const STOP_MS: u32 = 2000;
static WATCHER: Mutex<Option<Watcher>> = Mutex::new(None);

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Binding {
    generation: String,
    created: u64,
    session: u32,
    logon: u64,
    mode: String,
}
impl Binding {
    pub(super) fn valid(&self) -> bool {
        self.mode == "proxy"
            && self.created != 0
            && self.generation.len() == 48
            && self.generation.bytes().all(|v| v.is_ascii_hexdigit())
    }
}

fn owned(raw: HANDLE) -> Result<OwnedHandle, String> {
    if raw.is_null() || raw == INVALID_HANDLE_VALUE {
        return Err(FAILED.into());
    }
    // Called only for new handles returned by Windows, never inherited values.
    Ok(unsafe { OwnedHandle::from_raw_handle(raw) })
}

fn journal_path() -> Result<PathBuf, String> {
    if local_test_build() {
        return Err(FAILED.into());
    }
    let mut raw = null_mut();
    let result = unsafe { SHGetKnownFolderPath(&FOLDERID_LocalAppData, 0, null_mut(), &mut raw) };
    let root = if result >= 0 && !raw.is_null() {
        // SHGetKnownFolderPath returns a NUL-terminated, CoTaskMem-owned path.
        (0..32768)
            .find(|&i| unsafe { *raw.add(i) } == 0)
            .map(|n| std::ffi::OsString::from_wide(unsafe { slice::from_raw_parts(raw, n) }))
    } else {
        None
    };
    unsafe { CoTaskMemFree(raw.cast()) };
    let root = PathBuf::from(root.ok_or(FAILED)?);
    if !root.is_absolute() {
        return Err(FAILED.into());
    }
    Ok(root.join("com.vkarmani.desktop").join(JOURNAL_FILE))
}

fn account(process: HANDLE) -> Result<(u32, u64), String> {
    let mut raw = null_mut();
    if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut raw) } == 0 {
        return Err(FAILED.into());
    }
    let token = owned(raw)?;
    let mut session = 0u32;
    let mut stats: TOKEN_STATISTICS = unsafe { std::mem::zeroed() };
    let mut size = 0;
    if unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenSessionId,
            std::ptr::addr_of_mut!(session).cast(),
            std::mem::size_of_val(&session) as u32,
            &mut size,
        ) == 0
            || GetTokenInformation(
                token.as_raw_handle(),
                TokenStatistics,
                std::ptr::addr_of_mut!(stats).cast(),
                std::mem::size_of_val(&stats) as u32,
                &mut size,
            ) == 0
    } {
        return Err(FAILED.into());
    }
    let id = stats.AuthenticationId;
    Ok((session, (id.HighPart as u64) << 32 | id.LowPart as u64))
}

fn identify(process: HANDLE, generation: String) -> Result<Binding, String> {
    let (session, logon) = account(process)?;
    let [mut start, mut end, mut kernel, mut user]: [FILETIME; 4] = unsafe { std::mem::zeroed() };
    if unsafe { GetProcessTimes(process, &mut start, &mut end, &mut kernel, &mut user) } == 0 {
        return Err(FAILED.into());
    }
    let binding = Binding {
        generation,
        created: (start.dwHighDateTime as u64) << 32 | start.dwLowDateTime as u64,
        session,
        logon,
        mode: "proxy".into(),
    };
    if !binding.valid() {
        return Err(FAILED.into());
    }
    Ok(binding)
}

fn image(process: HANDLE) -> Result<Vec<u16>, String> {
    let mut path = vec![0u16; 32768];
    let mut size = path.len() as u32;
    if unsafe {
        QueryFullProcessImageNameW(process, PROCESS_NAME_WIN32, path.as_mut_ptr(), &mut size)
    } == 0
    {
        return Err(FAILED.into());
    }
    path.truncate(size as usize);
    Ok(path)
}

// Resolve the real parent independently of stdin or the journal. Keep the
// process HANDLE from before READY through the final ownership check.
fn parent_process() -> Result<OwnedHandle, String> {
    let snapshot = owned(unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) })?;
    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of_val(&entry) as u32;
    let mut found = unsafe { Process32FirstW(snapshot.as_raw_handle(), &mut entry) };
    while found != 0 && entry.th32ProcessID != std::process::id() {
        found = unsafe { Process32NextW(snapshot.as_raw_handle(), &mut entry) };
    }
    if found == 0 || entry.th32ParentProcessID == 0 {
        return Err(FAILED.into());
    }
    let parent = owned(unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
            0,
            entry.th32ParentProcessID,
        )
    })?;
    let me = unsafe { GetCurrentProcess() };
    if image(parent.as_raw_handle())? != image(me)?
        || account(parent.as_raw_handle())? != account(me)?
        || unsafe { WaitForSingleObject(parent.as_raw_handle(), 0) } != WAIT_TIMEOUT
    {
        return Err(FAILED.into());
    }
    Ok(parent)
}

fn same_transaction(initial: &ProxyJournal, current: &ProxyJournal) -> bool {
    // READY may be followed by intent, apply and restore. The identity and
    // both complete snapshots are immutable throughout these phases.
    let mut expected = initial.clone();
    expected.applied = current.applied;
    expected.unarmed = current.unarmed;
    expected == *current
        && current.trial.is_some()
        && (!current.unarmed || (initial.unarmed && !current.applied))
}

fn may_restore(initial: &ProxyJournal, current: &ProxyJournal) -> bool {
    !current.unarmed && same_transaction(initial, current)
}

fn matches_parent(journal: &ProxyJournal, pid: u32, binding: &Binding) -> bool {
    journal.version == 2
        && pid != 0
        && journal.owner_pid == pid
        && binding.valid()
        && journal.trial.as_ref() == Some(binding)
        && journal.target == ProxySettings::owned_target()
        && journal.unarmed != journal.applied
}

struct Watcher {
    child: Child,
    cancel: OwnedHandle,
    initial: ProxyJournal,
    ready: bool,
}
impl Watcher {
    fn alive(&self) -> bool {
        unsafe { WaitForSingleObject(self.child.as_raw_handle(), 0) == WAIT_TIMEOUT }
    }

    fn watching(&self, journal: &ProxyJournal) -> bool {
        self.ready && self.alive() && same_transaction(&self.initial, journal)
    }

    fn retain(&self, saved: Result<Option<ProxyJournal>, String>) -> bool {
        self.ready
            && self.alive()
            && match saved {
                Ok(Some(record)) => may_restore(&self.initial, &record),
                Ok(None) => false,
                // A transient read error grants no write authority. The observer
                // must read and match the journal again after process death.
                Err(_) => true,
            }
    }
}

pub(super) fn binding(path: &Path, journal: &ProxyJournal) -> Result<Binding, String> {
    if path != journal_path()? {
        return Err(FAILED.into());
    }
    let slot = WATCHER.lock().map_err(|_| FAILED)?;
    if slot
        .as_ref()
        .is_some_and(|watcher| watcher.watching(journal))
    {
        return journal.trial.clone().ok_or_else(|| FAILED.into());
    }
    identify(
        unsafe { GetCurrentProcess() },
        crate::compat_storage::durable::random_state_id()?,
    )
}

pub(super) fn after_failure(path: &Path) -> Result<(), String> {
    let keep = WATCHER
        .lock()
        .map_err(|_| FAILED)?
        .as_ref()
        .is_some_and(|watcher| watcher.retain(read_journal_at(path)));
    if keep {
        Ok(())
    } else {
        stop()
    }
}

pub(super) fn stop() -> Result<(), String> {
    let mut slot = WATCHER.lock().map_err(|_| FAILED)?;
    if let Some(watcher) = slot.as_mut() {
        let process = watcher.child.as_raw_handle();
        if unsafe { SetEvent(watcher.cancel.as_raw_handle()) } == 0
            || unsafe { WaitForSingleObject(process, STOP_MS) } != WAIT_OBJECT_0
        {
            // Handle retained at spawn. Never terminate a PID from disk.
            let _ = watcher.child.kill();
            if unsafe { WaitForSingleObject(process, STOP_MS) } != WAIT_OBJECT_0 {
                return Err("PROXY_RECOVERY_STOP_UNCONFIRMED".into());
            }
        }
        slot.take();
    }
    Ok(())
}

pub(super) fn check(journal: &ProxyJournal) -> Result<(), String> {
    if WATCHER
        .lock()
        .map_err(|_| FAILED)?
        .as_ref()
        .is_some_and(|w| w.watching(journal))
    {
        Ok(())
    } else {
        Err(FAILED.into())
    }
}

fn spawn_watcher(
    mut command: Command,
    journal: &ProxyJournal,
) -> Result<(Watcher, OwnedHandle), String> {
    let ready = owned(unsafe { CreateEventW(null(), 1, 0, null()) })?;
    let cancel = owned(unsafe { CreateEventW(null(), 1, 0, null()) })?;
    let child = command
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::piped())
        .stdout(Stdio::from(ready.try_clone().map_err(|_| FAILED)?))
        .stderr(Stdio::from(cancel.try_clone().map_err(|_| FAILED)?))
        .spawn()
        .map_err(|_| FAILED)?;
    Ok((
        Watcher {
            child,
            cancel,
            initial: journal.clone(),
            ready: false,
        },
        ready,
    ))
}

fn handshake(watcher: &mut Watcher, ready: &OwnedHandle, timeout: u32) -> Result<(), String> {
    let generation = &watcher.initial.trial.as_ref().ok_or(FAILED)?.generation;
    watcher
        .child
        .stdin
        .take()
        .ok_or(FAILED)?
        .write_all(generation.as_bytes())
        .map_err(|_| FAILED)?;
    let handles = [watcher.child.as_raw_handle(), ready.as_raw_handle()];
    let outcome = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, timeout) };
    if outcome != WAIT_OBJECT_0 + 1 || !watcher.alive() {
        return Err(FAILED.into());
    }
    watcher.ready = true;
    Ok(())
}

fn recovery_command(exe: &Path) -> Command {
    let mut command = Command::new(exe);
    command.arg(ARG);
    command
}

pub(super) fn arm(journal: &ProxyJournal) -> Result<(), String> {
    if check(journal).is_ok() {
        return Ok(());
    }
    stop()?;
    let mut slot = WATCHER.lock().map_err(|_| FAILED)?;
    let command = recovery_command(&std::env::current_exe().map_err(|_| FAILED)?);
    let (watcher, ready) = spawn_watcher(command, journal)?;
    // Retain the process before any fallible action, including the handshake.
    handshake(slot.insert(watcher), &ready, READY_MS)
}

fn channel() -> Result<(OwnedHandle, STARTUPINFOW, Binding), String> {
    let parent = parent_process()?;
    let mut startup: STARTUPINFOW = unsafe { std::mem::zeroed() };
    unsafe { GetStartupInfoW(&mut startup) };
    if startup.dwFlags & STARTF_USESTDHANDLES == 0
        || startup.hStdOutput == startup.hStdError
        || unsafe { WaitForSingleObject(startup.hStdError, 0) } != WAIT_TIMEOUT
    {
        return Err(FAILED.into());
    }
    let mut bytes = [0u8; 48];
    std::io::stdin()
        .read_exact(&mut bytes)
        .map_err(|_| FAILED)?;
    let expected = identify(
        parent.as_raw_handle(),
        std::str::from_utf8(&bytes).map_err(|_| FAILED)?.into(),
    )?;
    Ok((parent, startup, expected))
}

fn observe() -> Result<(), String> {
    let (parent, startup, expected) = channel()?;
    let process = parent.as_raw_handle();
    let path = journal_path()?;
    // Only this read is allowed while the parent is live. It is not a
    // recovery authorization and never attempts to take the parent's lock.
    let initial = read_journal_at(&path)?.ok_or(FAILED)?;
    if !matches_parent(&initial, unsafe { GetProcessId(process) }, &expected)
        || unsafe { WaitForSingleObject(process, 0) } != WAIT_TIMEOUT
        || unsafe { SetEvent(startup.hStdOutput) } == 0
    {
        return Err(FAILED.into());
    }
    // Cancellation wins simultaneous signals. There is no timer while active.
    let handles = [startup.hStdError, process];
    match unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, INFINITE) } {
        WAIT_OBJECT_0 => return Ok(()),
        value if value == WAIT_OBJECT_0 + 1 => {}
        _ => return Err(FAILED.into()),
    }
    let _lock = proxy_lock(&path)?;
    if unsafe { WaitForSingleObject(startup.hStdError, 0) } != WAIT_TIMEOUT
        || unsafe { WaitForSingleObject(process, 0) } != WAIT_OBJECT_0
    {
        return Err(FAILED.into());
    }
    let current = load_journal_at(&path)?.ok_or(FAILED)?;
    if !may_restore(&initial, &current) {
        return Err(FAILED.into());
    }
    restore_transaction(&mut NativeProxyBackend { path: &path }, &current)?;
    Ok(())
}

pub(crate) fn proxy_recovery_entry() -> Option<i32> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if !args
        .iter()
        .any(|arg| arg.to_string_lossy().starts_with(ARG))
    {
        return None;
    }
    Some(if args.len() == 1 && args[0] == ARG && observe().is_ok() {
        0
    } else {
        2
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn example() -> ProxyJournal {
        ProxyJournal {
            version: 2,
            owner_pid: std::process::id(),
            original: ProxySettings {
                flags: 13,
                server: "user".into(),
                bypass: "local".into(),
                pac: "pac".into(),
            },
            target: ProxySettings::owned_target(),
            applied: false,
            unarmed: true,
            trial: Some(identify(unsafe { GetCurrentProcess() }, "a".repeat(48)).unwrap()),
        }
    }

    #[test]
    fn refuses_legacy_owners_pid_reuse_other_sessions_modes_and_replaced_journals() {
        let initial = example();
        let owner = initial.trial.as_ref().unwrap();
        let accepts = |journal: &ProxyJournal| matches_parent(journal, initial.owner_pid, owner);
        assert!(accepts(&initial));
        let mut applied = initial.clone();
        applied.applied = true;
        applied.unarmed = false;
        assert!(same_transaction(&initial, &applied));
        for field in [
            "generation",
            "created",
            "session",
            "logon",
            "mode",
            "owner_pid",
            "legacy",
            "cancelled",
        ] {
            let mut other = applied.clone();
            let trial = other.trial.as_mut().unwrap();
            match field {
                "generation" => trial.generation = "b".repeat(48),
                "created" => trial.created += 1,
                "session" => trial.session += 1,
                "logon" => trial.logon += 1,
                "mode" => trial.mode = "tun".into(),
                "owner_pid" => other.owner_pid += 1,
                "legacy" => other.trial = None,
                _ => other.unarmed = true,
            }
            assert!(!accepts(&other), "{field}");
            assert!(!same_transaction(&initial, &other), "{field}");
        }
        applied.original.pac.push('x');
        assert!(!same_transaction(&initial, &applied));
        let mut legacy = serde_json::to_value(&initial).unwrap();
        legacy.as_object_mut().unwrap().remove("trial");
        let record = serde_json::from_value::<ProxyJournal>(legacy).unwrap();
        assert!(!accepts(&record));
    }

    #[test]
    fn preflight_never_authorizes_recovery_before_durable_setter_intent() {
        let initial = example();
        assert!(same_transaction(&initial, &initial));
        assert!(!may_restore(&initial, &initial));
        let mut current = initial.clone();
        current.unarmed = false;
        assert!(may_restore(&initial, &current));
        current.applied = true;
        assert!(may_restore(&initial, &current));
        current.original.pac.push('x');
        assert!(!may_restore(&initial, &current));
    }

    #[test]
    fn command_keeps_the_full_image_path_and_only_a_fixed_switch() {
        let path = Path::new(r"C:\Program Files\VKarmani Desktop\vkarmani-desktop.exe");
        let command = recovery_command(path);
        assert_eq!(command.get_program(), path);
        assert_eq!(command.get_args().collect::<Vec<_>>(), [ARG]);
    }

    #[test]
    fn closed_channel_roundtrip() {
        const CHILD: &str = "VKARMANI_PROXY_CHANNEL_UNIT";
        const TEST: &str = "proxy_transaction::trial::tests::closed_channel_roundtrip";
        if let Ok(case) = std::env::var(CHILD) {
            let (parent, startup, binding) = channel().unwrap();
            assert_eq!(binding.generation, "a".repeat(48));
            if case == "exit" {
                return;
            }
            if case == "ready" {
                assert_ne!(unsafe { SetEvent(startup.hStdOutput) }, 0);
            }
            let handles = [startup.hStdError, parent.as_raw_handle()];
            assert_eq!(
                unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, READY_MS) },
                WAIT_OBJECT_0
            );
            return;
        }
        let _guard = crate::HELPER_TEST_LOCK.lock().unwrap();
        for case in ["ready", "exit", "no-ack"] {
            let mut command = Command::new(std::env::current_exe().unwrap());
            command
                .args(["--exact", TEST, "--nocapture"])
                .env(CHILD, case);
            let journal = example();
            let (mut watcher, ready) = spawn_watcher(command, &journal).unwrap();
            let result = handshake(
                &mut watcher,
                &ready,
                if case == "no-ack" { 500 } else { READY_MS },
            );
            let mut pending = journal.clone();
            pending.unarmed = false;
            let retained = watcher.retain(Ok(Some(pending.clone())));
            let unreadable = watcher.retain(Err("temporary".into()));
            pending.original.pac.push('x');
            let replaced = watcher.retain(Ok(Some(pending)));
            let absent = watcher.retain(Ok(None));
            let unarmed = watcher.retain(Ok(Some(journal.clone())));
            let acknowledged = unsafe { SetEvent(watcher.cancel.as_raw_handle()) };
            let exit = unsafe { WaitForSingleObject(watcher.child.as_raw_handle(), STOP_MS) };
            if exit != WAIT_OBJECT_0 {
                let _ = terminate_child_with_timeout(&mut watcher.child, Duration::from_secs(2));
            }
            let status = watcher.child.try_wait().unwrap();
            assert_eq!(
                result.is_ok(),
                case == "ready",
                "case {case}, exit: {status:?}"
            );
            assert_ne!(acknowledged, 0);
            assert_eq!(exit, WAIT_OBJECT_0);
            assert!(status.unwrap().success());
            assert!(!watcher.watching(&journal));
            assert_eq!(retained, case == "ready");
            assert_eq!(unreadable, case == "ready");
            assert!(!replaced && !absent && !unarmed);
            assert!(!watcher.retain(Err("temporary".into())));
        }
    }
}
