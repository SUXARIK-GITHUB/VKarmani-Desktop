use super::*;

fn tun_destinations(interface: TunInterfacePlan) -> &'static [&'static str] {
    if interface.ipv6_guard {
        &["0.0.0.0", "128.0.0.0", "::", "8000::"]
    } else {
        &["0.0.0.0", "128.0.0.0"]
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub(crate) struct OwnedRoute {
    destination: String,
    prefix: u8,
    next_hop: String,
    interface_index: u32,
    #[serde(with = "luid_text")]
    interface_luid: u64,
    metric: u32,
    protocol: i32,
}
mod luid_text {
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(value: &u64, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&value.to_string())
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u64, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct RouteEntry {
    route: OwnedRoute,
    applied: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct RouteJournal {
    version: u8,
    owner_pid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    owner_created_at: Option<u64>,
    #[cfg(windows)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    adapter: Option<windows::AdapterReceipt>,
    entries: Vec<RouteEntry>,
}

trait RouteBackend {
    fn already_saved(&self, _journal: &RouteJournal) -> bool {
        false
    }
    fn check_install(
        &mut self,
        _journal: &RouteJournal,
        _route: &OwnedRoute,
    ) -> Result<(), String> {
        Ok(())
    }
    fn check_owner(
        &mut self,
        _journal: &RouteJournal,
        _route: &OwnedRoute,
        _deleting: bool,
    ) -> Result<(), String> {
        Ok(())
    }
    fn read(&mut self, route: &OwnedRoute) -> Result<Option<OwnedRoute>, String>;
    fn create(&mut self, route: &OwnedRoute) -> Result<(), String>;
    fn delete(&mut self, route: &OwnedRoute) -> Result<(), String>;
    fn save(&mut self, journal: &RouteJournal) -> Result<(), String>;
    fn clear(&mut self) -> Result<(), String>;
}

fn valid_owned_route(route: &OwnedRoute) -> bool {
    matches!(
        route.destination.as_str(),
        "0.0.0.0" | "128.0.0.0" | "::" | "8000::"
    ) && route.prefix == 1
        && route.interface_index > 0
        && route.interface_luid > 0
        && route.metric == 6
        && route.protocol == 3
        && route
            .destination
            .parse::<IpAddr>()
            .is_ok_and(|ip| route.next_hop == if ip.is_ipv4() { "0.0.0.0" } else { "::" })
}

fn same_owned_route(expected: &OwnedRoute, current: &OwnedRoute) -> bool {
    // Windows ifIndex can change. LUID and every route ownership field must
    // still match; an index alone never grants permission to delete a route.
    current.interface_index > 0
        && expected.interface_luid == current.interface_luid
        && expected.destination == current.destination
        && expected.prefix == current.prefix
        && expected.next_hop == current.next_hop
        && expected.metric == current.metric
        && expected.protocol == current.protocol
}

fn validate_owned_interface(
    expected_luid: u64,
    actual_luid: u64,
    alias: &str,
) -> Result<(), String> {
    if expected_luid == 0 || expected_luid != actual_luid || alias != TUN_INTERFACE_NAME {
        return Err("ROUTE_INTERFACE_CHANGED: cleanup отказался от другого адаптера.".into());
    }
    Ok(())
}

fn persist_revocation(
    backend: &mut impl RouteBackend,
    journal: &RouteJournal,
) -> Result<(), String> {
    if backend.save(journal).is_err() && !backend.already_saved(journal) {
        backend.save(journal).map_err(|error| {
            format!("ROUTE_OWNER_CHANGED: could not revoke delete permission: {error}")
        })?;
    }
    Ok(())
}

fn check_delete_owner(
    backend: &mut impl RouteBackend,
    journal: &mut RouteJournal,
    route: &OwnedRoute,
) -> Result<(), String> {
    if let Err(error) = backend.check_owner(journal, route, true) {
        // A proven replacement invalidates every half on this LUID, even
        // if the old alias or GUID returns. A busy owner or an unavailable
        // interface is inconclusive. Never overwrite a replaced journal.
        if error.starts_with("ROUTE_INTERFACE_CHANGED:") && backend.already_saved(journal) {
            for entry in &mut journal.entries {
                if entry.route.interface_luid == route.interface_luid {
                    entry.applied = false;
                }
            }
            persist_revocation(backend, journal)?;
        }
        return Err(error);
    }
    Ok(())
}

fn cleanup_routes(
    backend: &mut impl RouteBackend,
    journal: &mut RouteJournal,
) -> Result<(), String> {
    let mut conflict = None;
    for index in (0..journal.entries.len()).rev() {
        let entry = journal.entries[index].clone();
        match backend.read(&entry.route)? {
            None => {
                // A missing row also consumes the old permission. If the trim
                // fails, never leave the old applied=true as the retry record.
                journal.entries.remove(index);
                if let Err(error) = backend.save(journal) {
                    if journal.entries.is_empty() {
                        backend.clear()?;
                    } else {
                        backend.save(journal)?;
                    }
                    return Err(error);
                }
                continue;
            }
            Some(current) if same_owned_route(&entry.route, &current) && entry.applied => {
                check_delete_owner(backend, journal, &entry.route)?;
                // Consume permission durably before Delete. A crash or failed
                // readback must not allow deleting a newly created identical row.
                journal.entries[index].applied = false;
                if let Err(error) = backend.save(journal) {
                    // A failed confirmation can leave exactly this disarmed
                    // intent on disk. Only this invocation observed Create.
                    // A restarted caller with applied=false never enters here.
                    if !backend.already_saved(journal) {
                        journal.entries[index].applied = true;
                        return Err(error);
                    }
                }
                match backend.read(&entry.route)? {
                    None => (),
                    Some(row) if same_owned_route(&entry.route, &row) => {
                        check_delete_owner(backend, journal, &entry.route)?;
                        if let Err(error) = backend.delete(&entry.route) {
                            journal.entries[index].applied = true;
                            backend.save(journal)?;
                            return Err(error);
                        }
                    }
                    Some(_) => {
                        conflict = Some("ROUTE_OWNER_CHANGED: route changed before delete");
                        continue;
                    }
                }
                if !matches!(backend.read(&entry.route), Ok(None)) {
                    return Err(
                        "ROUTE_CLEANUP_UNCONFIRMED: отсутствие маршрута не подтверждено.".into(),
                    );
                }
            }
            Some(_) => {
                // Preserve this tuple, but still roll back independent, proven
                // entries. One foreign half must not strand the other half.
                if entry.applied {
                    // Matching again later cannot undo an observed replacement.
                    journal.entries[index].applied = false;
                    persist_revocation(backend, journal)?;
                }
                conflict = Some("ROUTE_OWNER_CHANGED: маршрут изменён или подготовлен без доказанного владения; сохранён для проверки.");
                continue;
            }
        }
        journal.entries.remove(index);
        backend.save(journal)?;
    }
    if let Some(error) = conflict {
        return Err(error.into());
    }
    backend.clear()
}

fn install_routes(
    backend: &mut impl RouteBackend,
    journal: &mut RouteJournal,
    routes: &[OwnedRoute],
) -> Result<(), String> {
    for route in routes {
        if !valid_owned_route(route) {
            return Err("ROUTE_INVALID: недопустимый owned route.".into());
        }
        backend.check_install(journal, route)?;
        if backend.read(route)?.is_some() {
            return Err(
                "ROUTE_CONFLICT: маршрут уже существует; чужой маршрут не заменяется.".into(),
            );
        }
        journal.entries.push(RouteEntry {
            route: route.clone(),
            applied: false,
        });
        if let Err(error) = backend.save(journal) {
            // No Create was called for this entry. Do not invent ownership or
            // attempt another journal write as though network rollback failed.
            journal.entries.pop();
            return Err(error);
        } // Durable intent before the OS mutation.
        if let Err(error) = backend
            .check_install(journal, route)
            .and_then(|_| backend.create(route))
        {
            // Failed Create does not confer ownership, even if another writer won the race.
            journal.entries.pop();
            if let Err(save) = backend.save(journal) {
                return Err(format!("{error}; journal: {save}"));
            }
            return Err(error);
        }
        // Create succeeded in this live process. Keep that proof for rollback
        // even if the following read fails; the durable intent stays unowned
        // until readback and save both succeed.
        journal.entries.last_mut().expect("route intent").applied = true;
        if !backend
            .read(route)?
            .as_ref()
            .is_some_and(|current| same_owned_route(route, current))
        {
            return Err("ROUTE_CREATE_UNCONFIRMED: запись не совпала с запросом.".into());
        }
        backend.save(journal)?;
        backend.check_install(journal, route)?;
    }
    Ok(())
}

fn install_routes_with_rollback(
    backend: &mut impl RouteBackend,
    journal: &mut RouteJournal,
    routes: &[OwnedRoute],
) -> Result<(), String> {
    let Err(error) = install_routes(backend, journal, routes) else {
        return Ok(());
    };
    // Install never deletes its own successful creates. Every such live proof
    // stays applied=true until this one, verified rollback boundary handles it.
    let created = journal.entries.iter().filter(|entry| entry.applied).count();
    if created == 0 {
        return Err(format!(
            "ROUTE_SETUP_NOT_STARTED: новые управляемые маршруты этой операцией не создавались; {error}"
        ));
    }
    Err(match cleanup_routes(backend, journal) {
        Ok(()) => format!("ROUTE_SETUP_ROLLED_BACK: создано {created}, отсутствие собственных маршрутов подтверждено; {error}"),
        Err(cleanup) if journal.entries.is_empty() => format!("ROUTE_ROLLBACK_JOURNAL_PENDING: создано {created}, отсутствие собственных маршрутов подтверждено; журнал не завершён: {cleanup}; причина: {error}"),
        Err(cleanup) => format!("ROUTE_ROLLBACK_UNCONFIRMED: создано {created}, восстановление не подтверждено; {error}; rollback: {cleanup}"),
    })
}

#[cfg(target_os = "windows")]
mod windows {
    use super::*;
    use windows_sys::{
        core::GUID,
        Win32::{
            Devices::{
                DeviceAndDriverInstallation::{
                    SetupDiDestroyDeviceInfoList, SetupDiEnumDeviceInfo, SetupDiGetClassDevsW,
                    SetupDiGetDevicePropertyW, SetupDiOpenDevRegKey, DICS_FLAG_GLOBAL,
                    DIGCF_PRESENT, DIREG_DRV, HDEVINFO, SP_DEVINFO_DATA,
                },
                Properties::{
                    DEVPKEY_Device_IsPresent, DEVPROPKEY, DEVPROP_TYPE_BOOLEAN, DEVPROP_TYPE_STRING,
                },
            },
            Foundation::{
                CloseHandle, ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER, ERROR_NOT_FOUND,
                ERROR_NO_MORE_ITEMS, FILETIME, HANDLE, INVALID_HANDLE_VALUE, WAIT_FAILED,
                WAIT_OBJECT_0, WAIT_TIMEOUT,
            },
            NetworkManagement::{
                IpHelper::*,
                Ndis::{
                    IfOperStatusDown, IfOperStatusNotPresent, IfOperStatusUp,
                    MediaConnectStateConnected, MediaConnectStateDisconnected,
                    MediaConnectStateUnknown, NET_LUID_LH,
                },
            },
            Networking::WinSock::*,
            System::{
                Com::CLSIDFromString,
                Registry::{
                    RegCloseKey, RegGetValueW, KEY_QUERY_VALUE, RRF_RT_REG_DWORD, RRF_RT_REG_SZ,
                },
                Threading::{
                    GetCurrentProcess, GetProcessTimes, OpenProcess, WaitForSingleObject,
                    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
                },
            },
        },
    };

    struct ProcessHandle(HANDLE);

    impl Drop for ProcessHandle {
        fn drop(&mut self) {
            unsafe { CloseHandle(self.0) };
        }
    }

    fn win32_error() -> u32 {
        std::io::Error::last_os_error().raw_os_error().unwrap_or(0) as u32
    }

    fn process_created_at(handle: HANDLE) -> Result<u64, u32> {
        let zero = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        let (mut created, mut exit, mut kernel, mut user) = (zero, zero, zero, zero);
        if unsafe { GetProcessTimes(handle, &mut created, &mut exit, &mut kernel, &mut user) } == 0
        {
            return Err(win32_error());
        }
        Ok((u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime))
    }

    #[derive(Debug, PartialEq, Eq)]
    enum OwnerObservation {
        Exited,
        Running,
        IdentityOnly(u64),
        Unknown(&'static str, u32),
    }

    fn open_owner(pid: u32, access: u32) -> Result<ProcessHandle, u32> {
        let handle = unsafe { OpenProcess(access, 0, pid) };
        if handle.is_null() {
            return Err(win32_error());
        }
        Ok(ProcessHandle(handle))
    }

    fn owner_observation(pid: u32, created_at: Option<u64>) -> OwnerObservation {
        let handle = match open_owner(pid, PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE)
        {
            Ok(handle) => handle,
            Err(ERROR_INVALID_PARAMETER) => return OwnerObservation::Exited,
            Err(ERROR_ACCESS_DENIED) if created_at.is_some() => {
                // Query-only can prove PID reuse, never that the same owner exited.
                return match open_owner(pid, PROCESS_QUERY_LIMITED_INFORMATION) {
                    Ok(handle) => match process_created_at(handle.0) {
                        Ok(created) => OwnerObservation::IdentityOnly(created),
                        Err(code) => OwnerObservation::Unknown("GetProcessTimes", code),
                    },
                    Err(ERROR_INVALID_PARAMETER) => OwnerObservation::Exited,
                    Err(code) => OwnerObservation::Unknown("OpenProcess(query)", code),
                };
            }
            Err(code) => return OwnerObservation::Unknown("OpenProcess", code),
        };
        match unsafe { WaitForSingleObject(handle.0, 0) } {
            WAIT_OBJECT_0 => OwnerObservation::Exited,
            WAIT_TIMEOUT if created_at.is_some() => match process_created_at(handle.0) {
                Ok(created) if Some(created) != created_at => {
                    OwnerObservation::IdentityOnly(created)
                }
                Ok(_) => OwnerObservation::Running,
                Err(code) => OwnerObservation::Unknown("GetProcessTimes", code),
            },
            WAIT_TIMEOUT => OwnerObservation::Running,
            WAIT_FAILED => OwnerObservation::Unknown("WaitForSingleObject", win32_error()),
            code => OwnerObservation::Unknown("WaitForSingleObject result", code),
        }
    }

    fn verify_previous_owner(
        journal: &RouteJournal,
        observe: impl FnOnce(u32, Option<u64>) -> OwnerObservation,
    ) -> Result<(), String> {
        let pid = journal.owner_pid;
        let current_pid = std::process::id();
        if pid == 0 || journal.owner_created_at == Some(0) {
            return Err("ROUTE_OWNER_UNKNOWN: invalid journal owner identity".into());
        }
        if pid == current_pid {
            let recorded = journal.owner_created_at.ok_or(
                "ROUTE_OWNER_UNKNOWN: current PID matches a legacy journal without creation identity",
            )?;
            let current = process_created_at(unsafe { GetCurrentProcess() })
                .map_err(|code| format!("ROUTE_OWNER_UNKNOWN: GetProcessTimes: Win32 {code}"))?;
            // The retained current identity proves either this owner or a
            // later process that reused its PID. Route validation still follows.
            if recorded <= current {
                return Ok(());
            }
            return Err(
                "ROUTE_OWNER_UNKNOWN: journal owner is newer than the current process".into(),
            );
        }
        let details =
            format!(
            "ownerPID={pid}, currentPID={current_pid}, ownerCreatedAt={:?}, entries={}, LUID={:?}",
            journal.owner_created_at,
            journal.entries.len(),
            journal.entries.first().map(|entry| entry.route.interface_luid),
        );
        match observe(pid, journal.owner_created_at) {
            OwnerObservation::Exited => Ok(()),
            OwnerObservation::IdentityOnly(created)
                if journal.owner_created_at.is_some_and(|owner| owner != created) =>
            {
                Ok(())
            }
            OwnerObservation::Running => Err(format!(
                "ROUTE_OWNER_ACTIVE: предыдущий owner process ещё активен. {details}"
            )),
            OwnerObservation::IdentityOnly(_) => Err(format!(
                "ROUTE_OWNER_UNKNOWN: невозможно проверить завершение предыдущего process. Win32 {ERROR_ACCESS_DENIED}; {details}"
            )),
            OwnerObservation::Unknown(operation, code) => Err(format!(
                "ROUTE_OWNER_UNKNOWN: невозможно проверить предыдущий process. {operation}: Win32 {code}; {details}"
            )),
        }
    }

    pub(super) fn interface_identity(index: u32) -> Result<(u64, String), String> {
        let mut row: MIB_IF_ROW2 = unsafe { std::mem::zeroed() };
        row.InterfaceIndex = index;
        let status = unsafe { GetIfEntry2(&mut row) };
        if status != 0 {
            return Err(format!("Не удалось проверить интерфейс: Win32 {status}."));
        }
        let end = row
            .Alias
            .iter()
            .position(|c| *c == 0)
            .unwrap_or(row.Alias.len());
        Ok((
            unsafe { row.InterfaceLuid.Value },
            String::from_utf16_lossy(&row.Alias[..end]),
        ))
    }
    #[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
    pub(crate) struct AdapterIdentity {
        guid: [u8; 16],
        #[serde(with = "luid_text")]
        luid: u64,
        kind: u32,
        description: String,
    }

    impl AdapterIdentity {
        fn is_wintun(&self) -> bool {
            self.guid != [0; 16]
                && self.luid != 0
                && self.kind == IF_TYPE_PROP_VIRTUAL
                && (self.description.eq_ignore_ascii_case("Xray Tunnel")
                    || self.description.to_ascii_lowercase().contains("wintun"))
        }
    }

    #[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
    pub(super) struct AdapterReceipt {
        version: u8,
        identity: AdapterIdentity,
        pid: u32,
        created_at: u64,
    }

    struct AdapterObservation {
        identity: AdapterIdentity,
        index: u32,
        media: i32,
        oper_status: i32,
    }

    impl AdapterObservation {
        fn details(&self) -> String {
            let AdapterIdentity {
                guid, luid, kind, ..
            } = self.identity;
            let guid = canonical_guid(guid);
            format!(
                "alias={TUN_INTERFACE_NAME}, GUID={guid}, LUID={luid}, index={}, ifType={kind}, Wintun={}, media={}, operStatus={}",
                self.index, self.identity.is_wintun(), self.media, self.oper_status,
            )
        }
    }

    fn canonical_guid(guid: [u8; 16]) -> String {
        let hex: String = guid.iter().map(|byte| format!("{byte:02x}")).collect();
        format!(
            "{}-{}-{}-{}-{}",
            &hex[..8],
            &hex[8..12],
            &hex[12..16],
            &hex[16..20],
            &hex[20..]
        )
    }

    fn wide_field(field: &[u16]) -> String {
        let end = field
            .iter()
            .position(|&unit| unit == 0)
            .unwrap_or(field.len());
        String::from_utf16_lossy(&field[..end])
    }

    fn guid_bytes(raw: GUID) -> [u8; 16] {
        let mut guid = [0; 16];
        guid[..4].copy_from_slice(&raw.data1.to_be_bytes());
        guid[4..6].copy_from_slice(&raw.data2.to_be_bytes());
        guid[6..8].copy_from_slice(&raw.data3.to_be_bytes());
        guid[8..].copy_from_slice(&raw.data4);
        guid
    }

    struct DeviceList(HDEVINFO);

    impl Drop for DeviceList {
        fn drop(&mut self) {
            unsafe { SetupDiDestroyDeviceInfoList(self.0) };
        }
    }

    #[derive(Clone, Copy)]
    enum WintunName {
        Missing,
        Unique([u8; 16]),
        Retired { guid: [u8; 16], luid: u64 },
        Duplicate,
    }

    fn named_wintun_device(only_present: bool) -> Result<WintunName, String> {
        // WintunOpenAdapter uses this device property, which Windows adapter
        // renames do not update. Reading it via SetupAPI has no Wintun side effects.
        const NET_CLASS: GUID = GUID::from_u128(0x4d36e972_e325_11ce_bfc1_08002be10318);
        const WINTUN_NAME: DEVPROPKEY = DEVPROPKEY {
            fmtid: GUID::from_u128(0x3361c968_2f2e_4660_b47e_699cdc4c32b9),
            pid: 3,
        };
        let fail = |api, code| format!("TUN_INTERFACE_OWNER_UNKNOWN: {api}: Win32 {code}");
        let mut matched = None;
        // The pinned Wintun uses SWD on supported Windows, ROOT on Windows 7.
        for enumerator in [r"SWD\Wintun", r"ROOT\Wintun"] {
            let enumerator: Vec<u16> = enumerator.encode_utf16().chain(Some(0)).collect();
            let devices = unsafe {
                SetupDiGetClassDevsW(
                    &NET_CLASS,
                    enumerator.as_ptr(),
                    null_mut(),
                    if only_present { DIGCF_PRESENT } else { 0 },
                )
            };
            if devices == INVALID_HANDLE_VALUE as HDEVINFO {
                return Err(fail("SetupDiGetClassDevsW", win32_error()));
            }
            let devices = DeviceList(devices);
            let mut ended = false;
            for index in 0..8192 {
                let mut node: SP_DEVINFO_DATA = unsafe { std::mem::zeroed() };
                node.cbSize = std::mem::size_of_val(&node) as u32;
                if unsafe { SetupDiEnumDeviceInfo(devices.0, index, &mut node) } == 0 {
                    let code = win32_error();
                    if code != ERROR_NO_MORE_ITEMS {
                        return Err(fail("SetupDiEnumDeviceInfo", code));
                    }
                    ended = true;
                    break;
                }
                let mut name = [0u16; 256];
                let mut kind = 0;
                if unsafe {
                    SetupDiGetDevicePropertyW(
                        devices.0,
                        &node,
                        &WINTUN_NAME,
                        &mut kind,
                        name.as_mut_ptr().cast(),
                        std::mem::size_of_val(&name) as u32,
                        null_mut(),
                        0,
                    )
                } == 0
                {
                    let code = win32_error();
                    if code == ERROR_NOT_FOUND {
                        continue; // WintunOpenAdapter also skips nodes without its name.
                    }
                    return Err(fail("SetupDiGetDevicePropertyW", code));
                }
                if kind != DEVPROP_TYPE_STRING
                    || !wide_field(&name).eq_ignore_ascii_case(TUN_INTERFACE_NAME)
                {
                    continue;
                }
                if matched.is_some() {
                    return Ok(WintunName::Duplicate);
                }
                let key = unsafe {
                    SetupDiOpenDevRegKey(
                        devices.0,
                        &node,
                        DICS_FLAG_GLOBAL,
                        0,
                        DIREG_DRV,
                        KEY_QUERY_VALUE,
                    )
                };
                if key == INVALID_HANDLE_VALUE {
                    return Err(fail("SetupDiOpenDevRegKey", win32_error()));
                }
                let value: Vec<u16> = "NetCfgInstanceId".encode_utf16().chain(Some(0)).collect();
                let mut guid = [0u16; 40];
                let mut bytes = std::mem::size_of_val(&guid) as u32;
                let status = unsafe {
                    RegGetValueW(
                        key,
                        null(),
                        value.as_ptr(),
                        RRF_RT_REG_SZ,
                        null_mut(),
                        guid.as_mut_ptr().cast(),
                        &mut bytes,
                    )
                };
                let retired_luid = if only_present {
                    None
                } else {
                    read_retired_wintun_luid(devices.0, &node, key)
                };
                unsafe { RegCloseKey(key) };
                if status != 0 {
                    return Err(fail("NetCfgInstanceId", status));
                }
                let mut parsed = GUID::from_u128(0);
                if bytes != 78
                    || guid[38] != 0
                    || unsafe { CLSIDFromString(guid.as_ptr(), &mut parsed) } != 0
                {
                    return Err(
                        "TUN_INTERFACE_OWNER_UNKNOWN: invalid Wintun NetCfgInstanceId".into(),
                    );
                }
                let guid = guid_bytes(parsed);
                matched = Some(match retired_luid {
                    Some(luid) => WintunName::Retired { guid, luid },
                    None => WintunName::Unique(guid),
                });
            }
            if !ended {
                return Err("TUN_INTERFACE_TABLE_LIMIT: Wintun devices".into());
            }
        }
        Ok(matched.unwrap_or(WintunName::Missing))
    }

    fn read_retired_wintun_luid(
        devices: HDEVINFO,
        node: &SP_DEVINFO_DATA,
        key: windows_sys::Win32::System::Registry::HKEY,
    ) -> Option<u64> {
        let (mut present, mut kind) = (0xff, 0);
        let read = unsafe {
            SetupDiGetDevicePropertyW(
                devices,
                node,
                &DEVPKEY_Device_IsPresent,
                &mut kind,
                &mut present,
                1,
                null_mut(),
                0,
            )
        };
        if read == 0 || kind != DEVPROP_TYPE_BOOLEAN || present != 0 {
            return None;
        }
        let read_dword = |name: &str| {
            let name: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
            let mut value = 0u32;
            let mut size = 4;
            let status = unsafe {
                RegGetValueW(
                    key,
                    null(),
                    name.as_ptr(),
                    RRF_RT_REG_DWORD,
                    null_mut(),
                    (&mut value as *mut u32).cast(),
                    &mut size,
                )
            };
            (status == 0 && size == 4).then_some(value)
        };
        let index = read_dword("NetLuidIndex")?;
        let kind = read_dword("*IfType")?;
        if index == 0 || index >= 1 << 24 || kind != IF_TYPE_PROP_VIRTUAL {
            return None;
        }
        // NET_LUID: 24 reserved bits, 24 NetLuidIndex bits, 16 IfType bits.
        Some((u64::from(kind) << 48) | (u64::from(index) << 24))
    }

    fn is_retired_wintun(current: &AdapterObservation, historical: WintunName) -> bool {
        // Xray v26.10.31 passes MD5("vkarmani-tun") as the requested Windows
        // GUID. The GUID corroborates absence here. It never grants ownership.
        let requested = guid_bytes(GUID::from_u128(0x9a83a959_4093_3468_b11a_96a80880587e));
        current.identity.is_wintun()
            && current.identity.guid == requested
            && current.media == MediaConnectStateUnknown
            && [IfOperStatusDown, IfOperStatusNotPresent].contains(&current.oper_status)
            && matches!(historical, WintunName::Retired { guid, luid }
                if guid == current.identity.guid && luid == current.identity.luid)
    }

    enum AdapterSnapshot {
        Absent,
        Matched(AdapterObservation),
        Pending(String),
    }

    fn reconcile_wintun_name(
        current: Option<AdapterObservation>,
        named_device: WintunName,
        starting: bool,
    ) -> Result<AdapterSnapshot, String> {
        let named_device = match named_device {
            WintunName::Missing => None,
            WintunName::Unique(guid) => Some(guid),
            WintunName::Retired { .. } => {
                return Err(
                    "TUN_INTERFACE_SNAPSHOT_INCONSISTENT: present query returned a retired node"
                        .into(),
                )
            }
            WintunName::Duplicate => {
                return Err(
                    "TUN_INTERFACE_DUPLICATE_WINTUN_NAME: multiple present devices match".into(),
                );
            }
        };
        match (current, named_device) {
            (None, None) => Ok(AdapterSnapshot::Absent),
            (Some(current), Some(guid)) if current.identity.guid == guid => {
                Ok(AdapterSnapshot::Matched(current))
            }
            (Some(current), Some(guid)) => Err(format!(
                "TUN_INTERFACE_GUID_CONFLICT: PnP NetCfgInstanceId={}; Windows {}",
                canonical_guid(guid),
                current.details()
            )),
            (Some(current), None) => {
                let details = format!(
                    "no present Wintun device returned for Windows {}",
                    current.details()
                );
                if current.identity.is_wintun()
                    && (starting
                        || (current.media == MediaConnectStateUnknown
                            && current.oper_status != IfOperStatusUp))
                {
                    Ok(AdapterSnapshot::Pending(details))
                } else {
                    Err(format!("TUN_INTERFACE_PNP_MISSING: {details}"))
                }
            }
            (None, Some(guid)) => {
                let details = format!(
                    "present Wintun NetCfgInstanceId={} without matching Windows alias",
                    canonical_guid(guid)
                );
                if starting {
                    Ok(AdapterSnapshot::Pending(details))
                } else {
                    Err(format!("TUN_INTERFACE_ALIAS_MISSING: {details}"))
                }
            }
        }
    }

    fn wait_for_adapter_snapshot(
        mut snapshot: impl FnMut() -> Result<AdapterSnapshot, String>,
        mut wait_for_change: impl FnMut() -> bool,
    ) -> Result<Option<AdapterObservation>, String> {
        loop {
            match snapshot()? {
                AdapterSnapshot::Absent => return Ok(None),
                AdapterSnapshot::Matched(current) => return Ok(Some(current)),
                AdapterSnapshot::Pending(details) => {
                    if !wait_for_change() {
                        return Err(format!("TUN_INTERFACE_SNAPSHOT_PENDING: {details}"));
                    }
                }
            }
        }
    }

    fn observe_windows_alias() -> Result<Option<AdapterObservation>, String> {
        let mut table = null_mut();
        let status = unsafe { GetIfTable2(&mut table) };
        if status != 0 || table.is_null() {
            return Err(format!("TUN_INTERFACE_TABLE_UNAVAILABLE: Win32 {status}"));
        }
        let count = unsafe { (*table).NumEntries } as usize;
        let result: Result<_, String> = if count <= 8192 {
            let rows = unsafe {
                std::slice::from_raw_parts(
                    std::ptr::addr_of!((*table).Table).cast::<MIB_IF_ROW2>(),
                    count,
                )
            };
            let mut matches = rows
                .iter()
                .filter(|row| wide_field(&row.Alias).eq_ignore_ascii_case(TUN_INTERFACE_NAME));
            let first = matches.next();
            if matches.next().is_some() {
                Err("TUN_INTERFACE_OWNER_UNKNOWN: multiple matching aliases".into())
            } else {
                Ok(first.map(|row| AdapterObservation {
                    identity: AdapterIdentity {
                        guid: guid_bytes(row.InterfaceGuid),
                        luid: unsafe { row.InterfaceLuid.Value },
                        kind: row.Type,
                        description: wide_field(&row.Description),
                    },
                    index: row.InterfaceIndex,
                    media: row.MediaConnectState,
                    oper_status: row.OperStatus,
                }))
            }
        } else {
            Err("TUN_INTERFACE_TABLE_LIMIT".into())
        };
        unsafe { FreeMibTable(table.cast()) };
        result
    }

    fn observe_adapter(starting: bool) -> Result<Option<AdapterObservation>, String> {
        // PnP presence and IP Helper do not share a snapshot. Give a one-sided
        // transition time to settle. An incomplete pair never authorizes reuse.
        let deadline = Instant::now() + Duration::from_secs(2);
        wait_for_adapter_snapshot(
            || {
                let current = observe_windows_alias()?;
                let present = named_wintun_device(true)?;
                if let Some(row) = current.as_ref().filter(|row| {
                    !starting
                        && matches!(present, WintunName::Missing)
                        && row.media == MediaConnectStateUnknown
                        && row.identity.is_wintun()
                }) {
                    if is_retired_wintun(row, named_wintun_device(false)?) {
                        verify_idle_configuration(row, true)?;
                        let same = observe_windows_alias()?.is_some_and(|after| {
                            after.index == row.index
                                && after.identity == row.identity
                                && after.media == row.media
                                && after.oper_status == row.oper_status
                        });
                        if same && matches!(named_wintun_device(true)?, WintunName::Missing) {
                            // This is a retained Windows row, with no openable
                            // device. Permit ordinary creation, never reuse.
                            return Ok(AdapterSnapshot::Absent);
                        }
                    }
                }
                reconcile_wintun_name(current, present, starting)
            },
            || {
                if Instant::now() >= deadline {
                    return false;
                }
                std::thread::sleep(Duration::from_millis(50));
                true
            },
        )
    }

    fn load_adapter_receipt(path: &Path) -> Result<Option<AdapterReceipt>, String> {
        let invalid = || {
            "TUN_INTERFACE_OWNER_UNKNOWN: protected adapter receipt invalid; original preserved"
                .to_string()
        };
        let Some(cipher) = crate::compat_storage::read_state_file(path, 4096).map_err(|error| {
            format!("TUN_INTERFACE_OWNER_UNKNOWN: protected adapter receipt unreadable: {error}")
        })?
        else {
            return Ok(None);
        };
        let text = decrypt_access_key(&cipher).map_err(|_| invalid())?;
        let receipt: AdapterReceipt = serde_json::from_str(&text).map_err(|_| invalid())?;
        if receipt.version != 1
            || receipt.pid == 0
            || receipt.created_at == 0
            || !receipt.identity.is_wintun()
        {
            return Err(invalid());
        }
        Ok(Some(receipt))
    }

    fn save_adapter_receipt(path: &Path, receipt: &AdapterReceipt) -> Result<(), String> {
        let text = serde_json::to_string(receipt).map_err(|error| error.to_string())?;
        atomic_write_text(path, &encrypt_access_key(&text)?, "TUN adapter receipt")
    }

    fn admit_idle_adapter(
        current: &AdapterObservation,
        receipt: Option<&AdapterReceipt>,
        observe_owner: impl FnOnce(u32, Option<u64>) -> OwnerObservation,
    ) -> Result<(), String> {
        if current.media == MediaConnectStateConnected {
            return Err(format!(
                "TUN_INTERFACE_ACTIVE: active link; {}",
                current.details()
            ));
        }
        let Some(receipt) = receipt.filter(|receipt| receipt.identity == current.identity) else {
            return Err(format!(
                "TUN_INTERFACE_OWNER_UNKNOWN: no matching protected receipt; {}",
                current.details()
            ));
        };
        if current.media != MediaConnectStateDisconnected
            || current.oper_status == IfOperStatusUp
            || current.index == 0
            || !current.identity.is_wintun()
        {
            return Err(format!(
                "TUN_INTERFACE_OWNER_UNKNOWN: link state or identity unconfirmed; {}",
                current.details()
            ));
        }
        let owner = format!(
            "ownerPID={}, ownerCreatedAt={}",
            receipt.pid, receipt.created_at
        );
        match observe_owner(receipt.pid, Some(receipt.created_at)) {
            OwnerObservation::Exited => Ok(()),
            OwnerObservation::IdentityOnly(created) if created != receipt.created_at => Ok(()),
            OwnerObservation::Running => Err(format!(
                "TUN_INTERFACE_ACTIVE: recorded Xray is alive; {owner}, {}",
                current.details()
            )),
            other => Err(format!(
                "TUN_INTERFACE_OWNER_UNKNOWN: Xray exit unconfirmed ({other:?}); {owner}, {}",
                current.details()
            )),
        }
    }

    fn expected_idle_address(row: &MIB_UNICASTIPADDRESS_ROW) -> bool {
        let ip = match unsafe { row.Address.si_family } {
            AF_INET => IpAddr::from(unsafe { row.Address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes() }),
            AF_INET6 => {
                let ip = std::net::Ipv6Addr::from(unsafe { row.Address.Ipv6.sin6_addr.u.Byte });
                if ip.segments()[0] & 0xffc0 == 0xfe80
                    && row.PrefixOrigin == IpPrefixOriginWellKnown
                {
                    return true;
                }
                IpAddr::from(ip)
            }
            _ => return false,
        };
        [TUN_GATEWAY_IPV4, TUN_GATEWAY_IPV6].iter().any(|gateway| {
            let (host, prefix) = gateway.split_once('/').expect("fixed TUN prefix");
            host.parse::<IpAddr>() == Ok(ip) && prefix.parse::<u8>() == Ok(row.OnLinkPrefixLength)
        })
    }

    // Xray may replace interface addresses and DNS at start and flush routes at
    // close. Even an owned interface may have externally configured state.
    fn verify_idle_configuration(
        current: &AdapterObservation,
        retired: bool,
    ) -> Result<(), String> {
        let luid = current.identity.luid;
        let mut addresses = null_mut();
        let status = unsafe { GetUnicastIpAddressTable(AF_UNSPEC, &mut addresses) };
        if status != 0 || addresses.is_null() {
            return Err(format!(
                "TUN_INTERFACE_ADDRESS_UNCONFIRMED: Win32 {status}; {}",
                current.details()
            ));
        }
        let count = unsafe { (*addresses).NumEntries } as usize;
        let addresses_ok = count <= 65536
            && unsafe {
                std::slice::from_raw_parts(
                    std::ptr::addr_of!((*addresses).Table).cast::<MIB_UNICASTIPADDRESS_ROW>(),
                    count,
                )
            }
            .iter()
            .filter(|row| unsafe { row.InterfaceLuid.Value == luid })
            .all(|row| {
                !retired && row.InterfaceIndex == current.index && expected_idle_address(row)
            });
        unsafe { FreeMibTable(addresses.cast()) };

        let mut routes = null_mut();
        let status = unsafe { GetIpForwardTable2(AF_UNSPEC, &mut routes) };
        if status != 0 || routes.is_null() {
            return Err(format!(
                "TUN_INTERFACE_ROUTES_UNCONFIRMED: Win32 {status}; {}",
                current.details()
            ));
        }
        let count = unsafe { (*routes).NumEntries } as usize;
        let routes_ok = count <= 65536
            && unsafe {
                std::slice::from_raw_parts(
                    std::ptr::addr_of!((*routes).Table).cast::<MIB_IPFORWARD_ROW2>(),
                    count,
                )
            }
            .iter()
            .filter(|row| unsafe { row.InterfaceLuid.Value == luid })
            .all(|row| {
                !retired && row.InterfaceIndex == current.index && row.Protocol == MIB_IPPROTO_LOCAL
            });
        unsafe { FreeMibTable(routes.cast()) };

        let dns_ok = if retired {
            // A retained NDIS row must have neither IP interface. Do not
            // substitute absent DNS data from GetAdaptersAddresses for this.
            interface_row(luid, AF_INET).0 == ERROR_NOT_FOUND
                && interface_row(luid, AF_INET6).0 == ERROR_NOT_FOUND
        } else {
            let dns = read_tun_dns(current.index, luid).map_err(|error| {
                format!(
                    "TUN_INTERFACE_DNS_UNCONFIRMED: {error}; {}",
                    current.details()
                )
            })?;
            dns.is_empty() || dns == TUN_DNS
        };
        if !addresses_ok || !routes_ok || !dns_ok {
            return Err(format!(
                "TUN_INTERFACE_CONFIGURATION_UNKNOWN: expected addresses={addresses_ok}, local routes only={routes_ok}, expected DNS={dns_ok}; {}",
                current.details(),
            ));
        }
        Ok(())
    }

    fn adapter_receipt_path(app: &AppHandle) -> Result<PathBuf, String> {
        Ok(runtime_output_dir(app)?.join("owned-tun-adapter-v1.dpapi"))
    }

    fn observe_reusable_adapter(app: &AppHandle) -> Result<Option<AdapterObservation>, String> {
        let receipt = load_adapter_receipt(&adapter_receipt_path(app)?)?;
        let Some(current) = observe_adapter(false)? else {
            return Ok(None);
        };
        admit_idle_adapter(&current, receipt.as_ref(), owner_observation)?;
        Ok(Some(current))
    }

    pub(super) fn preflight_adapter(app: &AppHandle) -> Result<(), String> {
        if let Some(current) = observe_reusable_adapter(app)? {
            verify_idle_configuration(&current, false)?;
        }
        Ok(())
    }

    pub(super) fn prepare_adapter(app: &AppHandle) -> Result<Option<AdapterIdentity>, String> {
        let Some(current) = observe_reusable_adapter(app)? else {
            return Ok(None);
        };
        verify_idle_configuration(&current, false)?;
        let after = observe_adapter(false)?
            .ok_or("TUN_INTERFACE_OWNER_UNKNOWN: alias disappeared during admission")?;
        if after.identity != current.identity
            || after.index != current.index
            || after.media != current.media
            || after.oper_status != current.oper_status
        {
            return Err(format!(
                "TUN_INTERFACE_OWNER_UNKNOWN: adapter changed during admission; {}",
                after.details()
            ));
        }
        let _ = append_runtime_event(
            app,
            &format!("TUN_INTERFACE_REUSE_ADMITTED: {}", current.details()),
        );
        Ok(Some(current.identity))
    }

    fn verify_started_adapter(
        current: &AdapterObservation,
        expected: Option<&AdapterIdentity>,
        link: (u32, u64),
    ) -> Result<(), String> {
        if (current.index, current.identity.luid) != link
            || current.media != MediaConnectStateConnected
            || current.oper_status != IfOperStatusUp
            || !current.identity.is_wintun()
            || expected.is_some_and(|expected| *expected != current.identity)
        {
            return Err(format!(
                "TUN_INTERFACE_GENERATION_UNCONFIRMED: {}",
                current.details()
            ));
        }
        Ok(())
    }

    pub(super) fn confirm_started_adapter(
        expected: Option<&AdapterIdentity>,
        link: (u32, u64),
    ) -> Result<AdapterIdentity, String> {
        let current =
            observe_adapter(true)?.ok_or("TUN_INTERFACE_GENERATION_UNCONFIRMED: alias missing")?;
        verify_started_adapter(&current, expected, link)?;
        Ok(current.identity)
    }

    fn child_created_at(child: &Child) -> Result<u64, String> {
        use std::os::windows::io::AsRawHandle;
        process_created_at(child.as_raw_handle())
            .map_err(|code| format!("TUN_INTERFACE_OWNER_UNKNOWN: GetProcessTimes: Win32 {code}"))
    }

    fn live_receipt(
        identity: AdapterIdentity,
        child: &mut Child,
    ) -> Result<AdapterReceipt, String> {
        let created_at = child_created_at(child)?;
        if child
            .try_wait()
            .map_err(|error| error.to_string())?
            .is_some()
        {
            return Err(
                "TUN_INTERFACE_OWNER_EXITED: Xray exited before recording the adapter".into(),
            );
        }
        Ok(AdapterReceipt {
            version: 1,
            identity,
            pid: child.id(),
            created_at,
        })
    }

    pub(super) fn record_adapter(
        app: &AppHandle,
        identity: AdapterIdentity,
        child: &mut Child,
    ) -> Result<(), String> {
        save_adapter_receipt(&adapter_receipt_path(app)?, &live_receipt(identity, child)?)?;
        if child
            .try_wait()
            .map_err(|error| error.to_string())?
            .is_some()
        {
            return Err(
                "TUN_INTERFACE_OWNER_EXITED: Xray exited before publishing the runtime".into(),
            );
        }
        Ok(())
    }

    pub(super) fn published_adapter(
        app: &AppHandle,
        child: &Child,
    ) -> Result<AdapterIdentity, String> {
        let root = runtime_output_path(app)?;
        let receipt = load_adapter_receipt(&root.join("owned-tun-adapter-v1.dpapi"))?
            .ok_or("TUN_INTERFACE_OWNER_UNKNOWN: adapter receipt missing")?;
        let journal = load(&WindowsRoutes {
            path: root.join("owned-tun-routes-v1.dpapi"),
            installing: None,
        })?
        .ok_or("TUN_ROUTES_NOT_READY: route journal missing")?;
        if receipt.pid != child.id()
            || receipt.created_at != child_created_at(child)?
            || journal.owner_pid != std::process::id()
            || journal.adapter.as_ref() != Some(&receipt)
        {
            return Err("TUN_INTERFACE_OWNER_UNKNOWN: Xray generation changed".into());
        }
        Ok(receipt.identity)
    }

    #[cfg(test)]
    fn adapter_fixture() -> (AdapterObservation, AdapterReceipt) {
        let identity = || AdapterIdentity {
            guid: [42; 16],
            luid: 88,
            kind: IF_TYPE_PROP_VIRTUAL,
            description: "Wintun Userspace Tunnel".into(),
        };
        (
            AdapterObservation {
                identity: identity(),
                index: 12,
                media: MediaConnectStateDisconnected,
                oper_status: 2,
            },
            AdapterReceipt {
                version: 1,
                identity: identity(),
                pid: 44,
                created_at: 200,
            },
        )
    }

    #[test]
    fn p038_route_recovery_requires_matching_wintun_and_xray_generation() {
        let (mut current, receipt) = adapter_fixture();
        assert!(route_receipt(None, None, &current).is_err());
        assert!(route_receipt(None, Some(&receipt), &current).is_ok());
        assert!(route_receipt(Some(&receipt), None, &current).is_ok());
        let mut newer = receipt.clone();
        newer.created_at += 1;
        assert!(route_receipt(Some(&receipt), Some(&newer), &current).is_err());
        assert!(route_receipt(Some(&newer), Some(&receipt), &current).is_ok());
        current.identity.guid[0] ^= 1;
        assert!(route_receipt(Some(&receipt), Some(&receipt), &current).is_err());
        assert!(route_receipt(None, Some(&receipt), &current).is_err());
    }

    #[test]
    fn tun026_xray_description_is_only_one_part_of_identity() {
        let (mut current, mut receipt) = adapter_fixture();
        current.identity.description = "Xray Tunnel".into();
        receipt.identity.description = "Xray Tunnel".into();
        let guid = current.identity.guid;
        let AdapterSnapshot::Matched(mut current) =
            reconcile_wintun_name(Some(current), WintunName::Unique(guid), true).unwrap()
        else {
            panic!("expected matching Wintun device");
        };
        assert!(admit_idle_adapter(&current, None, |_, _| OwnerObservation::Exited).is_err());
        assert!(
            admit_idle_adapter(&current, Some(&receipt), |_, _| OwnerObservation::Running).is_err()
        );
        admit_idle_adapter(&current, Some(&receipt), |_, _| OwnerObservation::Exited).unwrap();
        current.media = MediaConnectStateConnected;
        current.oper_status = IfOperStatusUp;
        let link = (current.index, current.identity.luid);
        verify_started_adapter(&current, Some(&receipt.identity), link).unwrap();
        current.identity.guid[0] ^= 1;
        assert!(verify_started_adapter(&current, Some(&receipt.identity), link).is_err());
        assert!(reconcile_wintun_name(Some(current), WintunName::Unique(guid), true).is_err());
    }

    #[test]
    fn tun026_reuse_rejects_operationally_up_even_with_disconnected_media() {
        let (mut current, receipt) = adapter_fixture();
        current.oper_status = IfOperStatusUp;
        let result = admit_idle_adapter(&current, Some(&receipt), |_, _| OwnerObservation::Exited);
        assert!(
            result.is_err(),
            "media=Disconnected but oper=Up was admitted"
        );
        current.oper_status = IfOperStatusDown;
        admit_idle_adapter(&current, Some(&receipt), |_, _| OwnerObservation::Exited).unwrap();
    }

    #[test]
    fn tun026_start_rechecks_oper_status_after_ready_snapshot() {
        let (mut current, receipt) = adapter_fixture();
        current.media = MediaConnectStateConnected;
        current.oper_status = IfOperStatusUp;
        let link = (current.index, current.identity.luid);
        verify_started_adapter(&current, Some(&receipt.identity), link).unwrap();
        current.oper_status = IfOperStatusDown;
        let result = verify_started_adapter(&current, Some(&receipt.identity), link);
        assert!(
            result.is_err(),
            "media=Connected but oper=Down was accepted after ready()"
        );
    }

    #[test]
    fn tun_adapter_reuse_requires_matching_receipt_idle_link_and_ended_generation() {
        let (mut current, receipt) = adapter_fixture();
        let no_process_lookup = |_, _| panic!("no owner lookup expected");
        assert!(admit_idle_adapter(&current, None, no_process_lookup)
            .unwrap_err()
            .starts_with("TUN_INTERFACE_OWNER_UNKNOWN"));
        current.index = 13; // The index is not persistent, unlike the journal's identity check.
        for owner in [
            OwnerObservation::Exited,
            OwnerObservation::IdentityOnly(201),
        ] {
            admit_idle_adapter(&current, Some(&receipt), |pid, created| {
                assert_eq!((pid, created), (44, Some(200)));
                owner
            })
            .unwrap();
        }
        for (owner, code) in [
            (OwnerObservation::Running, "TUN_INTERFACE_ACTIVE"),
            (
                OwnerObservation::IdentityOnly(200),
                "TUN_INTERFACE_OWNER_UNKNOWN",
            ),
            (
                OwnerObservation::Unknown("OpenProcess", 5),
                "TUN_INTERFACE_OWNER_UNKNOWN",
            ),
        ] {
            assert!(admit_idle_adapter(&current, Some(&receipt), |_, _| owner)
                .unwrap_err()
                .starts_with(code));
        }
        current.media = MediaConnectStateConnected;
        assert!(
            admit_idle_adapter(&current, Some(&receipt), no_process_lookup)
                .unwrap_err()
                .starts_with("TUN_INTERFACE_ACTIVE")
        );
        current.media = 0; // Unknown is not proof of inactivity.
        assert!(admit_idle_adapter(&current, Some(&receipt), no_process_lookup).is_err());
        current.media = MediaConnectStateDisconnected;
        current.identity.luid += 1;
        assert!(admit_idle_adapter(&current, Some(&receipt), no_process_lookup).is_err());
        current.identity.luid -= 1;
        current.identity.guid[0] ^= 1;
        assert!(admit_idle_adapter(&current, Some(&receipt), no_process_lookup).is_err());
        current.identity.guid[0] ^= 1;
        current.identity.description = "other adapter".into();
        assert!(admit_idle_adapter(&current, Some(&receipt), no_process_lookup).is_err());
    }

    #[test]
    fn tun_adapter_reports_a_real_guid_conflict_separately_from_missing_pnp() {
        let (current, _) = adapter_fixture();
        assert!(matches!(
            reconcile_wintun_name(None, WintunName::Missing, false),
            Ok(AdapterSnapshot::Absent)
        ));
        let guid = current.identity.guid;
        assert!(matches!(
            reconcile_wintun_name(Some(current), WintunName::Unique(guid), false),
            Ok(AdapterSnapshot::Matched(_))
        ));

        let (current, _) = adapter_fixture();
        let Err(conflict) =
            reconcile_wintun_name(Some(current), WintunName::Unique([5; 16]), false)
        else {
            panic!("different GUIDs must fail");
        };
        assert!(conflict.contains("TUN_INTERFACE_GUID_CONFLICT"));
        assert!(conflict.contains("05050505-0505-0505-0505-050505050505"));
        assert!(conflict.contains("2a2a2a2a-2a2a-2a2a-2a2a-2a2a2a2a2a2a"));
        assert!(reconcile_wintun_name(None, WintunName::Unique(guid), false).is_err());
        let (current, _) = adapter_fixture();
        let Err(duplicate) = reconcile_wintun_name(Some(current), WintunName::Duplicate, false)
        else {
            panic!("duplicate internal names must fail even when there is only one Windows alias");
        };
        assert!(duplicate.starts_with("TUN_INTERFACE_DUPLICATE_WINTUN_NAME"));
        let (current, _) = adapter_fixture();
        assert!(reconcile_wintun_name(Some(current), WintunName::Missing, false).is_err());
    }

    #[test]
    fn tun_adapter_waits_for_a_disappearing_interface_without_adopting_it() {
        let (mut stale, _) = adapter_fixture();
        stale.media = MediaConnectStateUnknown;
        let mut samples = [Some(stale), None].into_iter();
        let mut waits = 0;
        let result = wait_for_adapter_snapshot(
            || reconcile_wintun_name(samples.next().unwrap(), WintunName::Missing, false),
            || {
                waits += 1;
                true
            },
        )
        .unwrap();
        assert_eq!(waits, 1);
        assert!(result.is_none());

        let Err(pending) = wait_for_adapter_snapshot(
            || {
                let (mut stale, _) = adapter_fixture();
                stale.media = MediaConnectStateUnknown;
                reconcile_wintun_name(Some(stale), WintunName::Missing, false)
            },
            || false,
        ) else {
            panic!("a persistent incomplete pair must fail closed");
        };
        assert!(pending.starts_with("TUN_INTERFACE_SNAPSHOT_PENDING"));
    }

    #[test]
    fn tun_adapter_start_waits_for_pnp_and_then_confirms_same_link() {
        let (mut current, receipt) = adapter_fixture();
        current.media = MediaConnectStateConnected;
        let link = (current.index, current.identity.luid);
        let mut samples = [
            WintunName::Missing,
            WintunName::Unique(current.identity.guid),
        ]
        .into_iter();
        let result = wait_for_adapter_snapshot(
            || {
                let (mut current, _) = adapter_fixture();
                current.media = MediaConnectStateConnected;
                current.oper_status = IfOperStatusUp;
                reconcile_wintun_name(Some(current), samples.next().unwrap(), true)
            },
            || true,
        )
        .unwrap()
        .unwrap();
        verify_started_adapter(&result, Some(&receipt.identity), link).unwrap();
    }

    #[test]
    fn tun_adapter_guid_matches_windows_canonical_format() {
        let mut parsed = GUID::from_u128(0);
        let text = "{9A83A959-4093-3468-B11A-96A80880587E}";
        let input: Vec<u16> = text.encode_utf16().chain(Some(0)).collect();
        assert_eq!(unsafe { CLSIDFromString(input.as_ptr(), &mut parsed) }, 0);
        assert_eq!(
            guid_bytes(parsed),
            guid_bytes(GUID::from_u128(0x9a83a959_4093_3468_b11a_96a80880587e))
        );
        assert_eq!(
            canonical_guid(guid_bytes(parsed)),
            "9a83a959-4093-3468-b11a-96a80880587e"
        );
    }

    #[test]
    fn tun_adapter_retired_row_requires_nonpresent_matching_pnp_generation() {
        let (mut row, _) = adapter_fixture();
        row.identity.guid = guid_bytes(GUID::from_u128(0x9a83a959_4093_3468_b11a_96a80880587e));
        row.identity.luid = 14918723538255872;
        row.media = MediaConnectStateUnknown;
        row.oper_status = IfOperStatusDown;
        let historical = WintunName::Retired {
            guid: row.identity.guid,
            luid: row.identity.luid,
        };
        assert!(is_retired_wintun(&row, historical));
        assert!(!is_retired_wintun(
            &row,
            WintunName::Unique(row.identity.guid)
        ));
        assert!(!is_retired_wintun(&row, WintunName::Duplicate));
        row.identity.luid += 1 << 24;
        assert!(!is_retired_wintun(&row, historical));
        row.identity.luid -= 1 << 24;
        row.media = MediaConnectStateConnected;
        assert!(!is_retired_wintun(&row, historical));
        row.media = MediaConnectStateUnknown;
        row.oper_status = IfOperStatusUp;
        assert!(!is_retired_wintun(&row, historical));
    }

    #[test]
    fn tun_adapter_pnp_enumeration_is_read_only() {
        // Query the same device property as WintunOpenAdapter without loading
        // wintun.dll or triggering its orphan cleanup. No adapter is required.
        named_wintun_device(true).unwrap();
    }

    #[test]
    fn tun_adapter_runtime_must_use_the_observed_generation() {
        let (mut current, receipt) = adapter_fixture();
        let link = (current.index, current.identity.luid);
        assert!(verify_started_adapter(&current, Some(&receipt.identity), link).is_err());
        current.media = MediaConnectStateConnected;
        current.oper_status = IfOperStatusUp;
        verify_started_adapter(&current, None, link).unwrap();
        verify_started_adapter(&current, Some(&receipt.identity), link).unwrap();
        assert!(verify_started_adapter(&current, Some(&receipt.identity), (0, link.1)).is_err());
        current.identity.guid[1] ^= 1;
        assert!(verify_started_adapter(&current, Some(&receipt.identity), link).is_err());
        current.identity.kind = 6;
        assert!(verify_started_adapter(&current, None, link).is_err());
    }

    #[test]
    fn tun_adapter_receipt_round_trips_with_dpapi_and_preserves_invalid_state() {
        let (_, mut receipt) = adapter_fixture();
        let root = std::env::temp_dir().join(format!(
            "vkarmani-adapter-receipt-{}",
            crate::compat_storage::durable::random_state_id().unwrap()
        ));
        fs::create_dir(&root).unwrap();
        let path = root.join("owned-tun-adapter-v1.dpapi");
        assert!(load_adapter_receipt(&path).unwrap().is_none());
        for created_at in [200, 201] {
            receipt.created_at = created_at;
            save_adapter_receipt(&path, &receipt).unwrap();
            let loaded = load_adapter_receipt(&path).unwrap().unwrap();
            assert_eq!(loaded.identity, receipt.identity);
            assert_eq!(loaded.pid, receipt.pid);
            assert_eq!(loaded.created_at, created_at);
        }
        receipt.pid = 0;
        save_adapter_receipt(&path, &receipt).unwrap();
        let invalid = fs::read(&path).unwrap();
        assert!(load_adapter_receipt(&path).is_err());
        assert_eq!(fs::read(&path).unwrap(), invalid);
        fs::remove_file(path).unwrap();
        fs::remove_dir(root).unwrap();
    }

    #[test]
    fn tun_adapter_reuse_protects_manually_configured_addresses() {
        let mut row = unsafe { std::mem::zeroed::<MIB_UNICASTIPADDRESS_ROW>() };
        row.Address = address("172.19.0.1").unwrap();
        row.OnLinkPrefixLength = 32;
        assert!(expected_idle_address(&row));
        row.OnLinkPrefixLength = 24;
        assert!(!expected_idle_address(&row));
        row.Address = address("192.0.2.1").unwrap();
        assert!(!expected_idle_address(&row));
        row.Address = address("fdfe:dcba:9876::1").unwrap();
        row.OnLinkPrefixLength = 128;
        assert!(expected_idle_address(&row));
        row.Address = address("fe80::1").unwrap();
        row.PrefixOrigin = IpPrefixOriginManual;
        assert!(!expected_idle_address(&row));
        row.PrefixOrigin = IpPrefixOriginWellKnown;
        assert!(expected_idle_address(&row));
    }

    fn owned_interface(luid: u64) -> Result<AdapterObservation, String> {
        let mut row: MIB_IF_ROW2 = unsafe { std::mem::zeroed() };
        row.InterfaceLuid = NET_LUID_LH { Value: luid };
        let status = unsafe { GetIfEntry2(&mut row) };
        if status != 0 {
            return Err(format!("ROUTE_INTERFACE_UNAVAILABLE: Win32 {status}."));
        }
        validate_owned_interface(
            luid,
            unsafe { row.InterfaceLuid.Value },
            &wide_field(&row.Alias),
        )?;
        Ok(AdapterObservation {
            identity: AdapterIdentity {
                guid: guid_bytes(row.InterfaceGuid),
                luid,
                kind: row.Type,
                description: wide_field(&row.Description),
            },
            index: row.InterfaceIndex,
            media: row.MediaConnectState,
            oper_status: row.OperStatus,
        })
    }
    pub(super) fn find_index(alias: &str) -> Result<u32, String> {
        let wide: Vec<u16> = alias.encode_utf16().chain(Some(0)).collect();
        if wide[..wide.len() - 1].contains(&0) {
            return Err("Invalid interface alias".into());
        }
        let mut luid: NET_LUID_LH = unsafe { std::mem::zeroed() };
        let status = unsafe { ConvertInterfaceAliasToLuid(wide.as_ptr(), &mut luid) };
        if status != 0 {
            return Err(format!("Interface lookup: Win32 {status}"));
        }
        let mut index = 0;
        let status = unsafe { ConvertInterfaceLuidToIndex(&luid, &mut index) };
        if status != 0 || index == 0 {
            return Err(format!("Interface index: Win32 {status}"));
        }
        let (_, actual) = interface_identity(index)?;
        if actual != alias {
            return Err("Interface alias mismatch".into());
        }
        Ok(index)
    }
    fn address(ip: &str) -> Result<SOCKADDR_INET, String> {
        let mut value: SOCKADDR_INET = unsafe { std::mem::zeroed() };
        match ip
            .parse::<IpAddr>()
            .map_err(|_| "Некорректный route IP".to_string())?
        {
            IpAddr::V4(ip) => {
                value.Ipv4.sin_family = AF_INET;
                value.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(ip.octets());
            }
            IpAddr::V6(ip) => {
                value.Ipv6.sin6_family = AF_INET6;
                value.Ipv6.sin6_addr.u.Byte = ip.octets();
            }
        }
        Ok(value)
    }

    fn interface_row(luid: u64, family: u16) -> (u32, MIB_IPINTERFACE_ROW) {
        let mut row = unsafe { std::mem::zeroed::<MIB_IPINTERFACE_ROW>() };
        unsafe { InitializeIpInterfaceEntry(&mut row) };
        row.Family = family;
        row.InterfaceLuid = NET_LUID_LH { Value: luid };
        (unsafe { GetIpInterfaceEntry(&mut row) }, row)
    }

    fn ready_address(
        row: &MIB_UNICASTIPADDRESS_ROW,
        status: u32,
        index: u32,
        luid: u64,
        prefix: u8,
    ) -> bool {
        status == 0
            && row.InterfaceIndex == index
            && unsafe { row.InterfaceLuid.Value == luid }
            && row.OnLinkPrefixLength == prefix
            && row.DadState == IpDadStatePreferred
            && row.SkipAsSource == 0
    }

    #[test]
    fn tun_address_must_be_preferred_and_belong_to_the_current_luid() {
        let mut row = unsafe { std::mem::zeroed::<MIB_UNICASTIPADDRESS_ROW>() };
        row.InterfaceIndex = 42;
        row.InterfaceLuid = NET_LUID_LH { Value: 99 };
        row.OnLinkPrefixLength = 32;
        row.DadState = IpDadStatePreferred;
        assert!(ready_address(&row, 0, 42, 99, 32));
        assert!(!ready_address(&row, ERROR_NOT_FOUND, 42, 99, 32));
        assert!(!ready_address(&row, 0, 42, 100, 32));
        assert!(!ready_address(&row, 0, 43, 99, 32));
        assert!(!ready_address(&row, 0, 42, 99, 128));
        for state in [
            IpDadStateTentative,
            IpDadStateDuplicate,
            IpDadStateDeprecated,
        ] {
            row.DadState = state;
            assert!(!ready_address(&row, 0, 42, 99, 32));
        }
        row.DadState = IpDadStatePreferred;
        row.SkipAsSource = 1;
        assert!(!ready_address(&row, 0, 42, 99, 32));
    }

    // With no servers configured Windows can report exactly this site-scoped
    // IPv6 discovery triplet. Keep foreign, mixed or explicitly set lists intact.
    fn tun_dns_values(rows: &[(IpAddr, u32)], no_override: impl FnOnce() -> bool) -> Vec<String> {
        let discovery = rows.len() == 3
            && rows[0].1 != 0
            && rows.iter().enumerate().all(|(i, &(ip, scope))| {
                ip == IpAddr::V6(std::net::Ipv6Addr::new(
                    0xfec0,
                    0,
                    0,
                    0xffff,
                    0,
                    0,
                    0,
                    i as u16 + 1,
                )) && scope == rows[0].1
            });
        if discovery && no_override() {
            return Vec::new();
        }
        rows.iter().map(|(ip, _)| ip.to_string()).collect()
    }

    fn tun_dns_unconfigured(luid: u64) -> bool {
        use windows_sys::Win32::{
            Foundation::ERROR_FILE_NOT_FOUND, System::Registry::HKEY_LOCAL_MACHINE,
        };
        let mut guid = GUID::from_u128(0);
        if unsafe { ConvertInterfaceLuidToGuid(&NET_LUID_LH { Value: luid }, &mut guid) } != 0 {
            return false;
        }
        let id = canonical_guid(guid_bytes(guid));
        for service in ["Tcpip", "Tcpip6"] {
            let path: Vec<u16> = format!(
                r"SYSTEM\CurrentControlSet\Services\{service}\Parameters\Interfaces\{{{id}}}"
            )
            .encode_utf16()
            .chain([0])
            .collect();
            for name in [
                "NameServer",
                "ProfileNameServer",
                "DhcpNameServer",
                "Dhcpv6DNSServers",
            ] {
                let key: Vec<u16> = name.encode_utf16().chain([0]).collect();
                // One UTF-16 NUL fits. Larger values, binary values, denied reads
                // and unexpected errors never qualify as an automatic default.
                let mut value = [0u16];
                let mut size = 2;
                let status = unsafe {
                    RegGetValueW(
                        HKEY_LOCAL_MACHINE,
                        path.as_ptr(),
                        key.as_ptr(),
                        RRF_RT_REG_SZ,
                        null_mut(),
                        value.as_mut_ptr().cast(),
                        &mut size,
                    )
                };
                if status != ERROR_FILE_NOT_FOUND && !(status == 0 && size == 2 && value[0] == 0) {
                    return false;
                }
            }
        }
        true
    }

    fn read_tun_dns(index: u32, luid: u64) -> Result<Vec<String>, String> {
        let rows = read_interface_dns(index, luid)?;
        Ok(tun_dns_values(&rows, || tun_dns_unconfigured(luid)))
    }

    #[test]
    fn p038_only_scoped_unconfigured_windows_dns_defaults_are_empty() {
        let base: Vec<_> = ["fec0:0:0:ffff::1", "fec0:0:0:ffff::2", "fec0:0:0:ffff::3"]
            .map(|s| (s.parse::<IpAddr>().unwrap(), 1))
            .to_vec();
        let selected = TunInterfacePlan {
            ipv6_guard: true,
            adapter_dns: false,
        };
        let empty = tun_dns_values(&base, || true);
        assert!(ready_dns(selected, &empty));
        assert!(!ready_dns(
            TunInterfacePlan {
                adapter_dns: true,
                ..selected
            },
            &empty
        ));
        assert!(!ready_dns(selected, &tun_dns_values(&base, || false)));
        let mut mixed = base.clone();
        mixed.push(("1.1.1.1".parse().unwrap(), 0));
        let mut swapped = base.clone();
        swapped.swap(0, 1);
        let mut zones = base.clone();
        zones[1].1 = 2;
        let mut no_site = base.clone();
        for row in &mut no_site {
            row.1 = 0;
        }
        let mut foreign = base.clone();
        foreign[2].0 = "fec0:0:0:ffff::4".parse().unwrap();
        for rows in [mixed, swapped, zones, no_site, foreign, base[..2].to_vec()] {
            let values = tun_dns_values(&rows, || panic!("not the OS triplet"));
            assert!(!ready_dns(selected, &values));
            assert_eq!(values.len(), rows.len());
        }
    }

    fn ready_dns(interface: TunInterfacePlan, actual: &[String]) -> bool {
        // Selected expects no tunnel DNS servers, including after reuse.
        actual == interface.dns()
    }

    #[test]
    fn p038_selected_rejects_residual_full_tun_dns() {
        let mut plan = TunInterfacePlan {
            ipv6_guard: true,
            adapter_dns: false,
        };
        let previous = TUN_DNS.map(str::to_owned);
        assert!(ready_dns(plan, &[]));
        assert!(!ready_dns(plan, &previous));
        plan.adapter_dns = true;
        assert!(ready_dns(plan, &previous));
        assert!(!ready_dns(plan, &[]));
    }

    pub(super) fn ready(alias: &str, interface: TunInterfacePlan) -> Result<(u32, u64), String> {
        let index = find_index(alias)?;
        let (luid, actual) = interface_identity(index)?;
        validate_owned_interface(luid, luid, &actual)?;
        let mut link = unsafe { std::mem::zeroed::<MIB_IF_ROW2>() };
        link.InterfaceLuid = NET_LUID_LH { Value: luid };
        let status = unsafe { GetIfEntry2(&mut link) };
        if status != 0 || link.InterfaceIndex != index || link.OperStatus != 1 {
            return Err(format!(
                "TUN_INTERFACE_NOT_READY: index={index}, LUID={luid}, Win32 {status}"
            ));
        }
        for (gateway, prefix) in interface.gateways().iter().zip([32, 128]) {
            let ip = gateway.split_once('/').expect("fixed TUN prefix").0;
            let mut row = unsafe { std::mem::zeroed::<MIB_UNICASTIPADDRESS_ROW>() };
            unsafe { InitializeUnicastIpAddressEntry(&mut row) };
            row.InterfaceLuid = NET_LUID_LH { Value: luid };
            row.Address = address(ip)?;
            let family = unsafe { row.Address.si_family };
            let status = unsafe { GetUnicastIpAddressEntry(&mut row) };
            if !ready_address(&row, status, index, luid, prefix) {
                return Err(format!("TUN_ADDRESS_NOT_READY: index={index}, LUID={luid}, family={family}, dad={}, Win32 {status}", row.DadState));
            }
            let (status, ip_interface) = interface_row(luid, family);
            if status != 0 || ip_interface.InterfaceIndex != index || ip_interface.NlMtu != TUN_MTU
            {
                return Err(format!("TUN_MTU_UNCONFIRMED: index={index}, LUID={luid}, family={family}, MTU={}, Win32 {status}", ip_interface.NlMtu));
            }
        }
        if !interface.ipv6_guard && interface_row(luid, AF_INET6).0 != ERROR_NOT_FOUND {
            return Err(
                "TUN_IPV6_GUARD_REQUIRED: live adapter did not confirm disabled IPv6".into(),
            );
        }
        if !ready_dns(interface, &read_tun_dns(index, luid)?) {
            return Err(format!("TUN_DNS_UNCONFIRMED: index={index}, LUID={luid}"));
        }
        Ok((index, luid))
    }

    pub(super) fn confirm_effective_routes(
        index: u32,
        luid: u64,
        interface: TunInterfacePlan,
    ) -> Result<(), String> {
        // Read-only lookups in each journal-owned half. No socket or traffic.
        let samples = ["24.0.0.1", "198.51.100.1", "2001:db8::1", "a000::1"];
        for sample in &samples[..tun_destinations(interface).len()] {
            let mut row = unsafe { std::mem::zeroed::<MIB_IPFORWARD_ROW2>() };
            let mut source = unsafe { std::mem::zeroed::<SOCKADDR_INET>() };
            let destination = address(sample)?;
            let mut selected_index = 0;
            let selection = unsafe {
                GetBestInterfaceEx(
                    (&destination as *const SOCKADDR_INET).cast(),
                    &mut selected_index,
                )
            };
            let status = unsafe {
                GetBestRoute2(
                    null(),
                    index,
                    null(),
                    &destination,
                    0,
                    &mut row,
                    &mut source,
                )
            };
            if status != 0
                || selection != 0
                || selected_index != index
                || row.InterfaceIndex != index
                || unsafe { row.InterfaceLuid.Value != luid }
                || row.DestinationPrefix.PrefixLength != 1
                || row.Metric != 6
            {
                return Err(format!("TUN_EFFECTIVE_ROUTE_UNCONFIRMED: index={index}, LUID={luid}, Win32 {status}/{selection}, selectedIndex={selected_index}, routeMetric={}", row.Metric));
            }
        }
        Ok(())
    }
    fn row(route: &OwnedRoute) -> Result<MIB_IPFORWARD_ROW2, String> {
        let mut value: MIB_IPFORWARD_ROW2 = unsafe { std::mem::zeroed() };
        unsafe {
            InitializeIpForwardEntry(&mut value);
        }
        value.InterfaceLuid = NET_LUID_LH {
            Value: route.interface_luid,
        };
        // LUID is authoritative. Never fall back to a possibly recycled index.
        value.InterfaceIndex = 0;
        value.DestinationPrefix.Prefix = address(&route.destination)?;
        value.DestinationPrefix.PrefixLength = route.prefix;
        value.NextHop = address(&route.next_hop)?;
        value.Metric = route.metric;
        value.Protocol = route.protocol;
        Ok(value)
    }
    // Both results consume the old row's delete permission. The caller must
    // still confirm absence before it can retire the journal entry.
    fn route_delete_result(status: u32) -> Result<(), String> {
        if status == 0 || status == ERROR_NOT_FOUND {
            Ok(())
        } else {
            Err(format!("Route delete: Win32 {status}."))
        }
    }

    #[test]
    fn tun026_delete_not_found_requires_readback_without_rearming_ownership() {
        assert!(route_delete_result(0).is_ok());
        assert!(route_delete_result(ERROR_NOT_FOUND).is_ok());
        for status in [ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER] {
            assert!(route_delete_result(status).is_err());
        }
    }

    fn check_live_setup(state: &AppState, child: &mut Child) -> Result<(), String> {
        check_current_operation(state)?;
        if state
            .stop_requested
            .load(std::sync::atomic::Ordering::Acquire)
        {
            return Err("OPERATION_CANCELLED: ожидается отключение.".into());
        }
        if child
            .try_wait()
            .map_err(|error| error.to_string())?
            .is_some()
        {
            return Err("TUN_INTERFACE_OWNER_EXITED: Xray exited during route setup".into());
        }
        Ok(())
    }

    fn route_receipt<'a>(
        recorded: Option<&'a AdapterReceipt>,
        published: Option<&'a AdapterReceipt>,
        current: &AdapterObservation,
    ) -> Result<&'a AdapterReceipt, String> {
        // Legacy v1 did not embed a receipt. It still needs independent proof
        // from the protected adapter record before touching an existing row.
        let expected = recorded
            .or(published)
            .ok_or("ROUTE_OWNER_UNKNOWN: adapter receipt missing")?;
        if expected.version != 1
            || expected.pid == 0
            || expected.created_at == 0
            || !expected.identity.is_wintun()
            || expected.identity != current.identity
            || published
                .is_some_and(|other| other != expected && other.created_at >= expected.created_at)
        {
            return Err("ROUTE_INTERFACE_CHANGED: adapter or Xray generation changed".into());
        }
        Ok(expected)
    }

    pub(super) struct WindowsRoutes<'a> {
        pub(super) path: PathBuf,
        pub(super) installing: Option<(&'a AppState, &'a mut Child)>,
    }
    impl RouteBackend for WindowsRoutes<'_> {
        fn already_saved(&self, journal: &RouteJournal) -> bool {
            matches!(load(self), Ok(Some(stored)) if stored == *journal)
        }
        fn check_install(
            &mut self,
            journal: &RouteJournal,
            route: &OwnedRoute,
        ) -> Result<(), String> {
            let (state, child) = self
                .installing
                .as_mut()
                .ok_or("ROUTE_OWNER_UNKNOWN: missing child")?;
            let current = owned_interface(route.interface_luid)?;
            let receipt = route_receipt(journal.adapter.as_ref(), None, &current)?;
            verify_started_adapter(
                &current,
                Some(&receipt.identity),
                (route.interface_index, route.interface_luid),
            )?;
            check_live_setup(state, child)
        }
        fn check_owner(
            &mut self,
            journal: &RouteJournal,
            route: &OwnedRoute,
            deleting: bool,
        ) -> Result<(), String> {
            if deleting && self.installing.is_none() && !self.already_saved(journal) {
                return Err("ROUTE_OWNER_CHANGED: route journal replaced or unreadable".into());
            }
            let published =
                load_adapter_receipt(&self.path.with_file_name("owned-tun-adapter-v1.dpapi"))?;
            let current = owned_interface(route.interface_luid)?;
            let receipt = route_receipt(journal.adapter.as_ref(), published.as_ref(), &current)?;
            if let Some((_, child)) = self.installing.as_mut() {
                // This invocation alone can undo its own creates before the
                // unpublished child exits. Recovery never has that handle.
                if child.id() != receipt.pid || child_created_at(child)? != receipt.created_at {
                    return Err("ROUTE_OWNER_CHANGED: Xray generation changed".into());
                }
                if child
                    .try_wait()
                    .map_err(|error| error.to_string())?
                    .is_some()
                {
                    admit_idle_adapter(&current, Some(receipt), owner_observation)?;
                }
            } else if deleting {
                admit_idle_adapter(&current, Some(receipt), owner_observation)?;
            } else {
                verify_started_adapter(
                    &current,
                    Some(&receipt.identity),
                    (current.index, route.interface_luid),
                )?;
            }
            Ok(())
        }
        fn read(&mut self, route: &OwnedRoute) -> Result<Option<OwnedRoute>, String> {
            let mut value = row(route)?;
            let status = unsafe { GetIpForwardEntry2(&mut value) };
            if status == ERROR_NOT_FOUND {
                return Ok(None);
            }
            if status != 0 {
                return Err(format!("Route query: Win32 {status}."));
            }
            let mut current = route.clone();
            current.metric = value.Metric;
            current.protocol = value.Protocol;
            current.interface_index = value.InterfaceIndex;
            current.interface_luid = unsafe { value.InterfaceLuid.Value };
            Ok(Some(current))
        }
        fn create(&mut self, route: &OwnedRoute) -> Result<(), String> {
            let status = unsafe { CreateIpForwardEntry2(&row(route)?) };
            if status == 0 {
                Ok(())
            } else {
                Err(format!("Route create: Win32 {status}."))
            }
        }
        fn delete(&mut self, route: &OwnedRoute) -> Result<(), String> {
            let status = unsafe { DeleteIpForwardEntry2(&row(route)?) };
            route_delete_result(status)
        }
        fn save(&mut self, journal: &RouteJournal) -> Result<(), String> {
            let text = serde_json::to_string(journal)
                .map_err(|_| "Route journal serialization".to_string())?;
            atomic_write_text(&self.path, &encrypt_access_key(&text)?, "Owned routes")
        }
        fn clear(&mut self) -> Result<(), String> {
            match fs::remove_file(&self.path) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(_) => Err("Route journal removal failed".into()),
            }
        }
    }
    pub(super) fn backend<'a>(app: &AppHandle) -> Result<WindowsRoutes<'a>, String> {
        Ok(WindowsRoutes {
            path: runtime_output_dir(app)?.join("owned-tun-routes-v1.dpapi"),
            installing: None,
        })
    }
    pub(super) fn load(backend: &WindowsRoutes<'_>) -> Result<Option<RouteJournal>, String> {
        let Some(encrypted) = crate::compat_storage::read_state_file(&backend.path, 32768)
            .map_err(|error| format!("ROUTE_JOURNAL_READ_FAILED: original preserved: {error}"))?
        else {
            return Ok(None);
        };
        let text = decrypt_access_key(&encrypted)?;
        let journal: RouteJournal =
            serde_json::from_str(&text).map_err(|_| "Route journal corrupt".to_string())?;
        if journal.version != 1
            || journal.entries.len() > 4
            || journal.entries.iter().enumerate().any(|(i, e)| {
                !valid_owned_route(&e.route)
                    || e.route.interface_luid != journal.entries[0].route.interface_luid
                    || journal.entries[..i]
                        .iter()
                        .any(|prior| prior.route.destination == e.route.destination)
            })
        {
            return Err("Route journal invalid".into());
        }
        verify_previous_owner(&journal, owner_observation)?;
        // Check the adapter only for existing rows. A disappearing Wintun
        // must not prevent retirement of independently confirmed absences.
        Ok(Some(journal))
    }
    pub(super) fn cleanup(app: &AppHandle) -> Result<(), String> {
        let mut backend = backend(app)?;
        if let Some(mut journal) = load(&backend)? {
            cleanup_routes(&mut backend, &mut journal)?;
        }
        Ok(())
    }
    pub(super) fn configure(
        app: &AppHandle,
        interface_name: &str,
        interface: TunInterfacePlan,
        expected_adapter: Option<&AdapterIdentity>,
        child: &mut Child,
    ) -> Result<AdapterIdentity, String> {
        let state = app.state::<AppState>();
        let mut backend = backend(app)?;
        if load(&backend)?.is_some() {
            return Err("ROUTE_JOURNAL_PENDING: previous cleanup unconfirmed".into());
        }
        let deadline = Instant::now() + Duration::from_secs(6);
        let (index, luid) = loop {
            check_live_setup(&state, child)?;
            match ready(interface_name, interface) {
                Ok(value) => break value,
                Err(error) if Instant::now() >= deadline => return Err(error),
                Err(_) => std::thread::sleep(Duration::from_millis(50)),
            }
        };
        let adapter = confirm_started_adapter(expected_adapter, (index, luid))?;
        let routes = tun_destinations(interface)
            .iter()
            .map(|&ip| OwnedRoute {
                destination: ip.into(),
                prefix: 1,
                next_hop: if ip.contains(':') { "::" } else { "0.0.0.0" }.into(),
                interface_index: index,
                interface_luid: luid,
                metric: 6,
                protocol: 3,
            })
            .collect::<Vec<_>>();
        let mut journal = RouteJournal {
            version: 1,
            adapter: Some(live_receipt(adapter.clone(), child)?),
            owner_pid: std::process::id(),
            owner_created_at: Some(
                process_created_at(unsafe { GetCurrentProcess() }).map_err(|code| {
                    format!("ROUTE_OWNER_UNKNOWN: GetProcessTimes: Win32 {code}")
                })?,
            ),
            entries: Vec::new(),
        };
        backend.installing = Some((&state, child));
        install_routes_with_rollback(&mut backend, &mut journal, &routes)?;
        Ok(adapter)
    }
    #[test]
    fn read_only_native_route_query() {
        let mut table = null_mut();
        assert_eq!(unsafe { GetIpForwardTable2(AF_UNSPEC, &mut table) }, 0);
        assert!(!table.is_null());
        unsafe {
            FreeMibTable(table.cast());
        }
    }
    #[test]
    fn journal_refuses_a_live_other_process_then_allows_confirmed_exited_owner() {
        let _fixture = HELPER_TEST_LOCK.lock().unwrap();
        let root = std::env::temp_dir().join(format!(
            "vkarmani-journal-owner-{}",
            crate::compat_storage::durable::random_state_id().unwrap()
        ));
        fs::create_dir(&root).unwrap();
        let mut command = Command::new(system_program("powershell").unwrap());
        command
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "[Console]::In.ReadToEnd() | Out-Null",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        hide_child_console(&mut command);
        let mut child = OwnedXrayProcess::attach(command.spawn().unwrap()).unwrap();
        let state = AppState::default();
        check_live_setup(&state, &mut child).unwrap();
        state
            .stop_requested
            .store(true, std::sync::atomic::Ordering::Release);
        assert!(check_live_setup(&state, &mut child)
            .unwrap_err()
            .starts_with("OPERATION_CANCELLED"));
        state
            .stop_requested
            .store(false, std::sync::atomic::Ordering::Release);
        let mut backend = WindowsRoutes {
            path: root.join("owned-tun-routes-v1.dpapi"),
            installing: None,
        };
        backend
            .save(&RouteJournal {
                version: 1,
                adapter: None,
                owner_pid: child.id(),
                owner_created_at: None,
                entries: vec![],
            })
            .unwrap();
        let original = fs::read(&backend.path).unwrap();
        assert!(load(&backend)
            .unwrap_err()
            .starts_with("ROUTE_OWNER_ACTIVE:"));
        assert_eq!(fs::read(&backend.path).unwrap(), original);
        let handle = open_owner(child.id(), PROCESS_QUERY_LIMITED_INFORMATION).unwrap();
        let actual = process_created_at(handle.0).unwrap();
        let mut journal = RouteJournal {
            version: 1,
            adapter: None,
            owner_pid: child.id(),
            owner_created_at: Some(actual),
            entries: vec![],
        };
        backend.save(&journal).unwrap();
        assert!(load(&backend)
            .unwrap_err()
            .starts_with("ROUTE_OWNER_ACTIVE:"));
        // Exercise real OpenProcess/GetProcessTimes on a live process that
        // stands in for a recycled PID. Do not open or mutate any routes.
        journal.owner_created_at = Some(actual - 1);
        backend.save(&journal).unwrap();
        assert_eq!(
            load(&backend).unwrap().unwrap().owner_created_at,
            Some(actual - 1)
        );
        drop(handle);
        assert!(terminate_child_with_timeout(&mut child, Duration::from_secs(2)).is_some());
        assert!(check_live_setup(&state, &mut child)
            .unwrap_err()
            .starts_with("TUN_INTERFACE_OWNER_EXITED"));
        assert!(load(&backend).unwrap().unwrap().entries.is_empty());
        drop(child);
        backend.clear().unwrap();
        fs::remove_dir(root).unwrap();
    }

    #[test]
    fn uncertain_previous_owner_preserves_the_journal_and_distinguishes_win32_errors() {
        let mut journal = RouteJournal {
            version: 1,
            adapter: None,
            owner_pid: u32::MAX,
            owner_created_at: Some(42),
            entries: vec![],
        };
        for code in [5, 32, 33] {
            let error = verify_previous_owner(&journal, |_, _| {
                OwnerObservation::Unknown("OpenProcess", code)
            })
            .unwrap_err();
            assert!(error.starts_with("ROUTE_OWNER_UNKNOWN:"));
            assert!(error.contains(&format!("Win32 {code}")));
        }
        assert!(
            verify_previous_owner(&journal, |_, _| OwnerObservation::IdentityOnly(42)).is_err()
        );
        assert!(verify_previous_owner(&journal, |_, _| OwnerObservation::IdentityOnly(43)).is_ok());
        assert!(verify_previous_owner(&journal, |_, _| OwnerObservation::Exited).is_ok());
        journal.owner_created_at = None;
        assert!(
            verify_previous_owner(&journal, |_, _| OwnerObservation::IdentityOnly(43)).is_err()
        );
        journal.owner_pid = 0;
        assert!(verify_previous_owner(&journal, |_, _| panic!("invalid PID was queried")).is_err());
    }

    #[test]
    fn a_current_pid_with_no_generation_does_not_prove_legacy_route_ownership() {
        let actual = process_created_at(unsafe { GetCurrentProcess() }).unwrap();
        let mut journal = RouteJournal {
            version: 1,
            adapter: None,
            owner_pid: std::process::id(),
            owner_created_at: None,
            entries: vec![],
        };
        let unexpected = |_, _| panic!("current process uses its retained identity");
        assert!(verify_previous_owner(&journal, unexpected)
            .unwrap_err()
            .starts_with("ROUTE_OWNER_UNKNOWN:"));
        journal.owner_created_at = Some(actual);
        assert!(verify_previous_owner(&journal, unexpected).is_ok());
        journal.owner_created_at = Some(actual - 1);
        assert!(verify_previous_owner(&journal, unexpected).is_ok());
        journal.owner_created_at = Some(actual + 1);
        assert!(verify_previous_owner(&journal, unexpected).is_err());
    }
    #[test]
    fn route_journal_reader_refuses_linked_journal_without_trusting_it() {
        let root = std::env::temp_dir().join(format!(
            "vkarmani-route-reader-{}",
            crate::compat_storage::durable::random_state_id().unwrap()
        ));
        fs::create_dir(&root).unwrap();
        let original = root.join("original.dpapi");
        let linked = root.join("owned-tun-routes-v1.dpapi");
        let journal = RouteJournal {
            version: 1,
            adapter: None,
            owner_pid: std::process::id(),
            owner_created_at: None,
            entries: vec![],
        };
        let encrypted = encrypt_access_key(&serde_json::to_string(&journal).unwrap()).unwrap();
        fs::write(&original, &encrypted).unwrap();
        fs::hard_link(&original, &linked).unwrap();
        let result = load(&WindowsRoutes {
            path: linked.clone(),
            installing: None,
        });
        let preserved = fs::read_to_string(&original).unwrap();
        fs::remove_file(linked).unwrap();
        fs::remove_file(original).unwrap();
        fs::remove_dir(root).unwrap();
        assert!(
            result.is_err(),
            "linked recovery journal must be refused, not trusted or absent"
        );
        assert_eq!(preserved, encrypted);
    }
    #[test]
    fn route_journal_missing_locked_corrupt_and_oversize_remain_distinct() {
        use std::os::windows::fs::OpenOptionsExt;
        let root = std::env::temp_dir().join(format!(
            "vkarmani-route-errors-{}",
            crate::compat_storage::durable::random_state_id().unwrap()
        ));
        fs::create_dir(&root).unwrap();
        let backend = WindowsRoutes {
            path: root.join("owned-tun-routes-v1.dpapi"),
            installing: None,
        };
        assert!(load(&backend).unwrap().is_none());
        let journal = RouteJournal {
            version: 1,
            adapter: None,
            owner_pid: std::process::id(),
            owner_created_at: Some(process_created_at(unsafe { GetCurrentProcess() }).unwrap()),
            entries: vec![],
        };
        let encrypted = encrypt_access_key(&serde_json::to_string(&journal).unwrap()).unwrap();
        fs::write(&backend.path, &encrypted).unwrap();
        assert_eq!(load(&backend).unwrap().unwrap().version, 1);
        let locked = OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&backend.path)
            .unwrap();
        let error = load(&backend).unwrap_err();
        drop(locked);
        assert!(error.starts_with("ROUTE_JOURNAL_READ_FAILED"));
        assert_eq!(fs::read_to_string(&backend.path).unwrap(), encrypted);
        for invalid in [String::new(), "not-dpapi".into(), "x".repeat(32769)] {
            fs::write(&backend.path, &invalid).unwrap();
            assert!(load(&backend).is_err());
            assert_eq!(fs::read_to_string(&backend.path).unwrap(), invalid);
        }
        fs::remove_file(backend.path).unwrap();
        fs::remove_dir(root).unwrap();
    }
}

pub(crate) fn cleanup_tun_routes_for_app(
    app: &AppHandle,
    _interface_name: &str,
    _server_ips: &[String],
) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        windows::cleanup(app)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = app;
        Ok(())
    }
}
pub(crate) fn configure_tun_routes(
    app: &AppHandle,
    interface_name: &str,
    interface: TunInterfacePlan,
    expected_adapter: Option<&AdapterIdentity>,
    child: &mut OwnedXrayProcess,
) -> Result<AdapterIdentity, String> {
    #[cfg(target_os = "windows")]
    {
        windows::configure(app, interface_name, interface, expected_adapter, child)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (app, interface_name, interface, expected_adapter, child);
        Err("Windows TUN only".into())
    }
}

#[cfg(target_os = "windows")]
pub(crate) use windows::AdapterIdentity;
#[cfg(not(target_os = "windows"))]
pub(crate) struct AdapterIdentity;

pub(crate) fn preflight_owned_tun_adapter(app: &AppHandle) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        windows::preflight_adapter(app)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = app;
        Err("Windows TUN only".into())
    }
}

pub(crate) fn prepare_owned_tun_adapter(
    app: &AppHandle,
) -> Result<Option<AdapterIdentity>, String> {
    #[cfg(target_os = "windows")]
    {
        windows::prepare_adapter(app)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = app;
        Err("Windows TUN only".into())
    }
}

pub(crate) fn record_owned_tun_adapter(
    app: &AppHandle,
    adapter: AdapterIdentity,
    child: &mut OwnedXrayProcess,
) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        windows::record_adapter(app, adapter, child)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (app, adapter, child);
        Err("Windows TUN only".into())
    }
}

pub(crate) fn reconfirm_tun_runtime(
    app: &AppHandle,
    runtime: &mut ManagedCore,
) -> Result<(), String> {
    #[cfg(windows)]
    {
        let interface = runtime
            .tun_interface_plan
            .ok_or("TUN_INTERFACE_PLAN_MISSING")?;
        let adapter = windows::published_adapter(app, &runtime.child)?;
        confirm_tun_routes_ready(app, interface, &adapter)?;
        let observed = current_physical_binding()?;
        #[cfg(all(windows, feature = "tun-dns-trial"))]
        tun_dns_trial::confirm(
            runtime.child.dns_guard.as_ref(),
            runtime.tun_interface_plan,
            &observed,
        )?;
        confirm_tun_physical_binding(runtime.physical_binding.as_ref(), Ok(observed))?;
        if !runtime_listeners_ready(&mut runtime.child)? {
            return Err("XRAY_CONNECT_LISTENERS_LOST".into());
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = (app, runtime);
        Err("Windows TUN only".into())
    }
}

pub(crate) fn confirm_tun_routes_ready(
    app: &AppHandle,
    interface: TunInterfacePlan,
    adapter: &AdapterIdentity,
) -> Result<(), String> {
    let (status, routes) = owned_route_summary(app);
    #[cfg(target_os = "windows")]
    if tun_routes_confirmed(&status, &routes, Some(interface)) {
        let (index, luid) = windows::ready(TUN_INTERFACE_NAME, interface)?;
        if routes[0].interface_luid != luid {
            return Err("TUN_ROUTES_NOT_READY: adapter generation changed".into());
        }
        windows::confirm_started_adapter(Some(adapter), (index, luid))?;
        windows::confirm_effective_routes(index, luid, interface)?;
        let _ = append_runtime_event(app, &format!(
            "TUN_LINK_CONFIRMED: index={index}, LUID={luid}, Preferred, MTU={TUN_MTU}, ownedRoutes={}, adapterDnsConfigured={}",
            routes.len(), interface.adapter_dns,
        ));
        return Ok(());
    }
    #[cfg(not(target_os = "windows"))]
    let _ = (interface, adapter);
    Err(format!(
        "TUN_ROUTES_NOT_READY: ownership={status}, recorded={}",
        routes.len()
    ))
}

pub(crate) fn tun_routes_confirmed(
    status: &str,
    routes: &[OwnedRoute],
    interface: Option<TunInterfacePlan>,
) -> bool {
    status == "confirmed" && interface.is_some_and(|plan| complete_tun_route_set(routes, plan))
}

fn complete_tun_route_set(routes: &[OwnedRoute], interface: TunInterfacePlan) -> bool {
    let destinations = tun_destinations(interface);
    routes.len() == destinations.len()
        && routes.iter().all(|route| {
            valid_owned_route(route) && route.interface_luid == routes[0].interface_luid
        })
        && destinations
            .iter()
            .all(|destination| routes.iter().any(|route| route.destination == *destination))
}

fn route_journal_status(backend: &mut impl RouteBackend, journal: &RouteJournal) -> &'static str {
    if journal.entries.is_empty() || journal.entries.iter().any(|entry| !entry.applied) {
        return "unconfirmed";
    }
    for (index, entry) in journal.entries.iter().enumerate() {
        match backend.read(&entry.route) {
            Ok(Some(route)) if same_owned_route(&entry.route, &route) => {
                // load() rejects mixed LUIDs. Read the protected adapter
                // receipt once per observation rather than once per prefix.
                if index == 0 && backend.check_owner(journal, &route, false).is_err() {
                    return "unavailable";
                }
            }
            Ok(None) => return "missing",
            Ok(Some(_)) => return "changed",
            Err(_) => return "unavailable",
        }
    }
    "confirmed"
}
pub(crate) fn owned_route_summary(app: &AppHandle) -> (String, Vec<OwnedRoute>) {
    #[cfg(target_os = "windows")]
    {
        // A readback must not create the directory or launch an ACL writer.
        let Ok(root) = runtime_output_path(app) else {
            return ("unavailable".into(), vec![]);
        };
        let mut query = windows::WindowsRoutes {
            path: root.join("owned-tun-routes-v1.dpapi"),
            installing: None,
        };
        match windows::load(&query) {
            Ok(None) => ("none".into(), vec![]),
            Ok(Some(journal)) => {
                let status = route_journal_status(&mut query, &journal);
                (
                    status.into(),
                    journal.entries.into_iter().map(|e| e.route).collect(),
                )
            }
            Err(_) => ("unavailable".into(), vec![]),
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = app;
        ("unsupported".into(), vec![])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[derive(Default)]
    struct Fake {
        routes: Vec<OwnedRoute>,
        journal: Option<RouteJournal>,
        creates: usize,
        deletes: usize,
        checks: usize,
        cancel_on: Option<usize>,
        fail_create: Option<usize>,
        fail_save: bool,
        fail_delete: bool,
        reads: usize,
        fail_read_on: Option<usize>,
        saves: usize,
        fail_save_on: Option<usize>,
        delete_ack_without_removal: bool,
        fail_save_from: Option<usize>,
        clears: usize,
        mismatch_on_check: Option<usize>,
    }
    impl RouteBackend for Fake {
        fn check_install(&mut self, _: &RouteJournal, _: &OwnedRoute) -> Result<(), String> {
            self.checks += 1;
            if self.cancel_on == Some(self.checks) {
                return Err("OPERATION_CANCELLED".into());
            }
            Ok(())
        }
        fn read(&mut self, route: &OwnedRoute) -> Result<Option<OwnedRoute>, String> {
            self.reads += 1;
            if self.fail_read_on == Some(self.reads) {
                return Err("injected read".into());
            }
            Ok(self
                .routes
                .iter()
                .find(|r| {
                    r.destination == route.destination && r.interface_luid == route.interface_luid
                })
                .cloned())
        }
        fn create(&mut self, r: &OwnedRoute) -> Result<(), String> {
            self.creates += 1;
            if self.fail_create == Some(self.creates) {
                return Err("injected create".into());
            }
            self.routes.push(r.clone());
            Ok(())
        }
        fn delete(&mut self, r: &OwnedRoute) -> Result<(), String> {
            if self.fail_delete {
                return Err("injected delete".into());
            }
            self.deletes += 1;
            if !self.delete_ack_without_removal {
                // IP Helper selects a route by LUID/prefix/next hop, not by
                // the transient interface index, metric or protocol.
                self.routes.retain(|x| {
                    x.destination != r.destination
                        || x.prefix != r.prefix
                        || x.next_hop != r.next_hop
                        || x.interface_luid != r.interface_luid
                });
            }
            Ok(())
        }
        fn save(&mut self, j: &RouteJournal) -> Result<(), String> {
            self.saves += 1;
            if self.fail_save
                || self.fail_save_on == Some(self.saves)
                || self.fail_save_from.is_some_and(|from| self.saves >= from)
            {
                return Err("injected disk".into());
            }
            self.journal = Some(j.clone());
            Ok(())
        }
        fn clear(&mut self) -> Result<(), String> {
            self.clears += 1;
            self.journal = None;
            Ok(())
        }
    }
    #[cfg(windows)]
    struct DiskFake {
        state: Fake,
        disk: windows::WindowsRoutes<'static>,
    }
    #[cfg(windows)]
    impl RouteBackend for DiskFake {
        fn check_owner(
            &mut self,
            _: &RouteJournal,
            route: &OwnedRoute,
            _: bool,
        ) -> Result<(), String> {
            if let Some(remaining) = self.state.mismatch_on_check.as_mut() {
                *remaining -= 1;
                if *remaining == 0 {
                    self.state.mismatch_on_check = None;
                    return validate_owned_interface(
                        route.interface_luid,
                        route.interface_luid,
                        "other",
                    );
                }
            }
            Ok(())
        }
        fn already_saved(&self, journal: &RouteJournal) -> bool {
            disk_snapshot(self) == *journal
        }
        fn read(&mut self, r: &OwnedRoute) -> Result<Option<OwnedRoute>, String> {
            self.state.read(r)
        }
        fn create(&mut self, r: &OwnedRoute) -> Result<(), String> {
            self.state.create(r)
        }
        fn delete(&mut self, r: &OwnedRoute) -> Result<(), String> {
            self.state.delete(r)
        }
        fn save(&mut self, j: &RouteJournal) -> Result<(), String> {
            let prior = self.state.journal.clone();
            self.state.save(j)?;
            if let Err(error) = self.disk.save(j) {
                self.state.journal = prior;
                return Err(error);
            }
            Ok(())
        }
        fn clear(&mut self) -> Result<(), String> {
            self.disk.clear()?;
            self.state.clear()
        }
    }
    #[cfg(windows)]
    fn disk_fixture() -> (PathBuf, DiskFake, Vec<File>) {
        let root = std::env::temp_dir().join(format!(
            "vkarmani-route-transaction-{}",
            crate::compat_storage::durable::random_state_id().unwrap()
        ));
        fs::create_dir(&root).unwrap();
        let guards = lock_runtime_parent_paths(&root.join("synthetic-config.json")).unwrap();
        let backend = DiskFake {
            state: Fake::default(),
            disk: windows::WindowsRoutes {
                path: root.join("owned-tun-routes-v1.dpapi"),
                installing: None,
            },
        };
        (root, backend, guards)
    }
    #[cfg(windows)]
    fn disk_snapshot(backend: &DiskFake) -> RouteJournal {
        let cipher = crate::compat_storage::read_state_file(&backend.disk.path, 32768)
            .unwrap()
            .unwrap();
        let plain = decrypt_access_key(&cipher).unwrap();
        assert!(!cipher.contains("interfaceLuid"));
        serde_json::from_str(&plain).unwrap()
    }
    #[cfg(windows)]
    fn finish_disk(root: PathBuf, mut backend: DiskFake, guards: Vec<File>) {
        backend.disk.clear().unwrap();
        assert_eq!(
            fs::read_dir(&root).unwrap().count(),
            0,
            "no partial temporary files"
        );
        drop(guards);
        fs::remove_dir(root).unwrap();
    }
    #[test]
    #[cfg(windows)]
    fn disk_journal_first_and_repeated_save_keep_dpapi_with_live_runtime_pins() {
        let (root, mut backend, guards) = disk_fixture();
        let mut j = journal();
        backend.save(&j).unwrap();
        assert!(disk_snapshot(&backend).entries.is_empty());
        j.entries.push(RouteEntry {
            route: route("0.0.0.0"),
            applied: false,
        });
        backend.save(&j).unwrap();
        assert!(!disk_snapshot(&backend).entries[0].applied);
        j.entries[0].applied = true;
        backend.save(&j).unwrap();
        assert!(disk_snapshot(&backend).entries[0].applied);
        finish_disk(root, backend, guards);
    }
    #[test]
    #[cfg(windows)]
    fn restarted_backend_recovers_applied_entries_without_touching_foreign_routes() {
        let (root, mut backend, guards) = disk_fixture();
        let mut foreign = route("0.0.0.0");
        foreign.interface_luid += 1;
        backend.state.routes.push(foreign.clone());
        let mut j = journal();
        install_routes_with_rollback(
            &mut backend,
            &mut j,
            &[route("0.0.0.0"), route("128.0.0.0")],
        )
        .unwrap();
        let mut recovered = disk_snapshot(&backend);
        assert!(recovered.entries.iter().all(|e| e.applied));
        backend.state = Fake {
            routes: backend.state.routes.clone(),
            ..Fake::default()
        };
        cleanup_routes(&mut backend, &mut recovered).unwrap();
        assert_eq!(backend.state.routes, vec![foreign]);
        assert_eq!(backend.state.deletes, 2);
        assert!(!backend.disk.path.exists());
        finish_disk(root, backend, guards);
    }
    #[test]
    #[cfg(windows)]
    fn locked_initial_intent_changes_no_routes_and_preserves_last_good_cipher() {
        use std::os::windows::fs::OpenOptionsExt;
        let (root, mut backend, guards) = disk_fixture();
        let mut j = journal();
        backend.save(&j).unwrap();
        let original = fs::read(&backend.disk.path).unwrap();
        let blocker = OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&backend.disk.path)
            .unwrap();
        backend.state.saves = 0;
        let started = Instant::now();
        let error =
            install_routes_with_rollback(&mut backend, &mut j, &[route("0.0.0.0")]).unwrap_err();
        assert!(started.elapsed() < Duration::from_secs(3));
        assert!(error.starts_with("ROUTE_SETUP_NOT_STARTED:"));
        assert!(error.contains("новые управляемые маршруты этой операцией не создавались"));
        // Windows reports 32 for a pinned parent and may report 5 for an open
        // target; the writer verifies the latter conflict before bounded retry.
        assert!(
            error.contains("os error 32") || error.contains("os error 5"),
            "actual held-file result: {error}"
        );
        assert!(!error.contains("rollback:"));
        assert_eq!(
            (
                backend.state.creates,
                backend.state.deletes,
                backend.state.saves,
                backend.state.clears
            ),
            (0, 0, 1, 0)
        );
        assert!(j.entries.is_empty());
        drop(blocker);
        assert_eq!(fs::read(&backend.disk.path).unwrap(), original);
        install_routes_with_rollback(&mut backend, &mut j, &[route("0.0.0.0")]).unwrap();
        cleanup_routes(&mut backend, &mut j).unwrap();
        finish_disk(root, backend, guards);
    }
    #[test]
    #[cfg(windows)]
    fn partial_create_and_rollback_save_failure_recover_from_durable_journal() {
        for fail_rollback_save in [false, true] {
            let (root, mut backend, guards) = disk_fixture();
            let mut foreign = route("0.0.0.0");
            foreign.interface_luid += 1;
            backend.state.routes.push(foreign.clone());
            backend.state.fail_create = Some(2);
            // Permission is consumed on write 5, journal trim is write 6.
            backend.state.fail_save_from = fail_rollback_save.then_some(6);
            let mut j = journal();
            let error = install_routes_with_rollback(
                &mut backend,
                &mut j,
                &[route("0.0.0.0"), route("128.0.0.0")],
            )
            .unwrap_err();
            assert_eq!(backend.state.routes, vec![foreign.clone()]);
            assert_eq!(backend.state.deletes, 1);
            if fail_rollback_save {
                assert!(error.starts_with("ROUTE_ROLLBACK_JOURNAL_PENDING:"));
                let mut recovered = disk_snapshot(&backend);
                assert_eq!(recovered.entries.len(), 1);
                backend.state = Fake {
                    routes: vec![foreign.clone()],
                    ..Fake::default()
                }; // new process/backend state
                cleanup_routes(&mut backend, &mut recovered).unwrap();
                assert_eq!(backend.state.deletes, 0); // removed route is already absent
            } else {
                assert!(error.starts_with("ROUTE_SETUP_ROLLED_BACK:"));
            }
            assert_eq!(backend.state.routes, vec![foreign]);
            assert!(!backend.disk.path.exists());
            finish_disk(root, backend, guards);
        }
    }
    #[test]
    #[cfg(windows)]
    fn p038_confirmation_write_failure_rolls_back_before_dropping_live_proof() {
        let (root, mut backend, guards) = disk_fixture();
        backend.state.fail_save_from = Some(2);
        let error = install_routes_with_rollback(&mut backend, &mut journal(), &[route("0.0.0.0")])
            .unwrap_err();
        let mut recovered = disk_snapshot(&backend);
        assert!(!recovered.entries[0].applied);
        let remaining = backend.state.routes.clone();
        let deletes = backend.state.deletes;
        backend.state = Fake {
            routes: remaining.clone(),
            ..Fake::default()
        };
        let retry = cleanup_routes(&mut backend, &mut recovered);
        finish_disk(root, backend, guards);
        assert!(remaining.is_empty(), "live Create proof lost on return");
        assert_eq!(deletes, 1);
        assert!(error.starts_with("ROUTE_ROLLBACK_JOURNAL_PENDING:"));
        assert!(retry.is_ok());
    }

    #[test]
    #[cfg(windows)]
    fn confirmation_save_failure_and_failed_delete_retain_proof_for_retry() {
        let (root, mut backend, guards) = disk_fixture();
        backend.state.fail_save_from = Some(2);
        backend.state.fail_delete = true;
        let mut j = journal();
        let error =
            install_routes_with_rollback(&mut backend, &mut j, &[route("0.0.0.0")]).unwrap_err();
        assert!(error.starts_with("ROUTE_ROLLBACK_UNCONFIRMED:"));
        assert!(j.entries[0].applied);
        assert!(!disk_snapshot(&backend).entries[0].applied);
        assert_eq!(backend.state.routes.len(), 1);
        backend.state.fail_delete = false;
        backend.state.fail_save_from = None;
        // A fresh caller cannot inherit the in-memory proof of Create.
        let mut restarted = disk_snapshot(&backend);
        assert!(cleanup_routes(&mut backend, &mut restarted)
            .unwrap_err()
            .starts_with("ROUTE_OWNER_CHANGED"));
        assert_eq!(backend.state.deletes, 0);
        cleanup_routes(&mut backend, &mut j).unwrap();
        assert!(backend.state.routes.is_empty());
        finish_disk(root, backend, guards);
    }
    #[test]
    #[cfg(windows)]
    fn restarted_unconfirmed_intent_never_authorizes_deleting_matching_route() {
        let (root, mut backend, guards) = disk_fixture();
        let mut j = journal();
        j.entries.push(RouteEntry {
            route: route("0.0.0.0"),
            applied: false,
        });
        backend.save(&j).unwrap();
        let original = fs::read(&backend.disk.path).unwrap();
        let mut recovered = disk_snapshot(&backend);
        backend.state = Fake {
            routes: vec![route("0.0.0.0")],
            ..Fake::default()
        };
        assert!(cleanup_routes(&mut backend, &mut recovered)
            .unwrap_err()
            .starts_with("ROUTE_OWNER_CHANGED:"));
        assert_eq!(backend.state.deletes, 0);
        assert_eq!(fs::read(&backend.disk.path).unwrap(), original);
        finish_disk(root, backend, guards);
    }
    #[test]
    fn summary_queries_actual_routes_and_does_not_confuse_journal_with_truth() {
        let mut fake = Fake::default();
        let owned = route("0.0.0.0");
        let journal = RouteJournal {
            version: 1,
            #[cfg(windows)]
            adapter: None,
            owner_pid: std::process::id(),
            owner_created_at: None,
            entries: vec![RouteEntry {
                route: owned.clone(),
                applied: true,
            }],
        };
        assert_eq!(route_journal_status(&mut fake, &journal), "missing");
        fake.routes.push(owned);
        assert_eq!(route_journal_status(&mut fake, &journal), "confirmed");
        fake.routes[0].metric += 1;
        assert_eq!(route_journal_status(&mut fake, &journal), "changed");
        assert_eq!(fake.deletes, 0);
    }
    fn route(ip: &str) -> OwnedRoute {
        OwnedRoute {
            destination: ip.into(),
            prefix: 1,
            next_hop: if ip.contains(':') { "::" } else { "0.0.0.0" }.into(),
            interface_index: 14,
            interface_luid: 14000,
            metric: 6,
            protocol: 3,
        }
    }
    fn journal() -> RouteJournal {
        RouteJournal {
            version: 1,
            #[cfg(windows)]
            adapter: None,
            owner_pid: 1,
            owner_created_at: None,
            entries: vec![],
        }
    }
    #[test]
    fn interface_luid_keeps_full_u64_identity_in_journal_and_ipc() {
        let mut r = route("0.0.0.0");
        r.interface_luid = u64::MAX;
        let text = serde_json::to_string(&r).unwrap();
        assert!(text.contains("\"18446744073709551615\""));
        assert_eq!(serde_json::from_str::<OwnedRoute>(&text).unwrap(), r);
    }
    #[test]
    fn successful_create_remains_owned_when_first_readback_fails() {
        let mut f = Fake {
            fail_read_on: Some(2),
            ..Fake::default()
        };
        let mut j = journal();
        assert_eq!(
            install_routes(&mut f, &mut j, &[route("0.0.0.0")]).unwrap_err(),
            "injected read"
        );
        assert_eq!(f.routes.len(), 1);
        // The durable intent alone is still insufficient after a crash. The
        // live process, however, observed Create succeed and can roll it back.
        assert!(!f.journal.as_ref().unwrap().entries[0].applied);
        assert!(j.entries[0].applied);
        cleanup_routes(&mut f, &mut j).unwrap();
        assert_eq!(f.deletes, 1);
        assert!(f.routes.is_empty());
        assert!(f.journal.is_none());
    }
    #[test]
    fn rollback_delete_ack_requires_absence_before_discarding_ownership() {
        let mut f = Fake {
            fail_save_on: Some(2),
            delete_ack_without_removal: true,
            ..Fake::default()
        };
        let mut j = journal();
        assert!(install_routes(&mut f, &mut j, &[route("0.0.0.0")]).is_err());
        assert_eq!(f.routes.len(), 1);
        assert_eq!(j.entries.len(), 1);
        assert!(j.entries[0].applied);
        assert!(cleanup_routes(&mut f, &mut j)
            .unwrap_err()
            .starts_with("ROUTE_CLEANUP_UNCONFIRMED"));
        assert_eq!(j.entries.len(), 1);
        assert!(!j.entries[0].applied);
        f.delete_ack_without_removal = false;
        assert!(cleanup_routes(&mut f, &mut j)
            .unwrap_err()
            .starts_with("ROUTE_OWNER_CHANGED"));
        assert_eq!(f.deletes, 1);
        assert_eq!(f.routes.len(), 1);
        f.routes.clear(); // only external removal now permits journal retirement
        cleanup_routes(&mut f, &mut j).unwrap();
        assert!(f.routes.is_empty());
        assert!(f.journal.is_none());
    }
    #[test]
    fn p038_cancellation_before_and_after_each_create_rolls_back_only_live_proof() {
        for cancel in 1..=6 {
            let mut f = Fake {
                cancel_on: Some(cancel),
                ..Fake::default()
            };
            let mut j = journal();
            let error = install_routes_with_rollback(
                &mut f,
                &mut j,
                &[route("0.0.0.0"), route("128.0.0.0")],
            )
            .unwrap_err();
            assert!(error.contains("OPERATION_CANCELLED"));
            assert_eq!(f.creates, cancel / 3);
            assert_eq!(f.deletes, f.creates);
            assert!(f.routes.is_empty() && j.entries.is_empty());
        }
    }

    #[test]
    fn p038_absent_route_and_failed_trim_cannot_delete_a_foreign_recreation() {
        let mut f = Fake::default();
        let mut j = journal();
        let own = route("0.0.0.0");
        install_routes(&mut f, &mut j, std::slice::from_ref(&own)).unwrap();
        f.routes.clear();
        f.fail_save_on = Some(f.saves + 1);
        assert!(cleanup_routes(&mut f, &mut j).is_err());
        f.routes.push(own.clone());
        if let Some(mut recovered) = f.journal.clone() {
            let _ = cleanup_routes(&mut f, &mut recovered);
        }
        assert_eq!(f.deletes, 0);
        assert_eq!(f.routes, vec![own]);
    }

    #[test]
    #[cfg(windows)]
    fn p038_changed_metric_revokes_delete_across_journal_reload() {
        for fail_first_save in [false, true] {
            let (root, mut backend, guards) = disk_fixture();
            let mut j = journal();
            let original = route("0.0.0.0");
            install_routes(&mut backend, &mut j, std::slice::from_ref(&original)).unwrap();
            backend.state.routes[0].metric = 99;
            backend.state.fail_save_on = fail_first_save.then_some(backend.state.saves + 1);
            assert!(cleanup_routes(&mut backend, &mut j)
                .unwrap_err()
                .starts_with("ROUTE_OWNER_CHANGED"));
            assert_eq!(backend.state.deletes, 0);

            let mut recovered = disk_snapshot(&backend);
            backend.state = Fake {
                routes: vec![original.clone()],
                ..Fake::default()
            };
            let retry = cleanup_routes(&mut backend, &mut recovered);
            let deletes = backend.state.deletes;
            let remaining = std::mem::take(&mut backend.state.routes);
            cleanup_routes(&mut backend, &mut recovered).unwrap();
            assert!(!backend.disk.path.exists());
            finish_disk(root, backend, guards);
            assert_eq!(deletes, 0, "the old tuple no longer identifies our route");
            assert_eq!(remaining, vec![original]);
            assert!(retry.unwrap_err().starts_with("ROUTE_OWNER_CHANGED"));
        }
    }

    #[test]
    #[cfg(windows)]
    fn changed_interface_revokes_both_halves_even_if_the_original_identity_returns() {
        for (check, fail_save) in [(1, false), (2, false), (1, true), (2, true)] {
            let (root, mut backend, guards) = disk_fixture();
            let original = [route("0.0.0.0"), route("128.0.0.0")];
            let mut j = journal();
            install_routes(&mut backend, &mut j, &original).unwrap();
            backend.state.mismatch_on_check = Some(check);
            backend.state.fail_save_on = fail_save.then_some(backend.state.saves + check);
            let error = cleanup_routes(&mut backend, &mut j).unwrap_err();
            let mut recovered = disk_snapshot(&backend);
            let retry = cleanup_routes(&mut backend, &mut recovered);
            let remaining = std::mem::take(&mut backend.state.routes);
            let deletes = backend.state.deletes;
            cleanup_routes(&mut backend, &mut recovered).unwrap();
            finish_disk(root, backend, guards);
            assert!(error.starts_with("ROUTE_INTERFACE_CHANGED"));
            assert_eq!(deletes, 0);
            assert_eq!(remaining, original);
            assert!(retry.unwrap_err().starts_with("ROUTE_OWNER_CHANGED"));
        }
    }

    #[test]
    fn p038_foreign_row_does_not_strand_other_confirmed_routes() {
        let mut f = Fake::default();
        let mut j = journal();
        install_routes(&mut f, &mut j, &[route("0.0.0.0"), route("128.0.0.0")]).unwrap();
        f.routes[1].metric = 99;
        let foreign = f.routes[1].clone();
        assert!(cleanup_routes(&mut f, &mut j)
            .unwrap_err()
            .starts_with("ROUTE_OWNER_CHANGED"));
        assert_eq!(f.routes, vec![foreign]);
        let recovered = f.journal.clone().unwrap();
        assert_eq!(recovered.entries.len(), 1);
        assert_eq!(recovered.entries[0].route, route("128.0.0.0"));
        assert!(!recovered.entries[0].applied);
    }

    #[test]
    fn tun026_delete_readback_failure_cannot_delete_a_foreign_recreation() {
        let mut f = Fake::default();
        let mut j = journal();
        let own = route("0.0.0.0");
        install_routes(&mut f, &mut j, std::slice::from_ref(&own)).unwrap();
        f.fail_read_on = Some(f.reads + 3);
        assert!(cleanup_routes(&mut f, &mut j).is_err());
        assert_eq!(f.deletes, 1);
        assert!(f.routes.is_empty());
        f.routes.push(own.clone());
        let mut disk = f.journal.clone().unwrap();
        let result = cleanup_routes(&mut f, &mut disk);
        assert_eq!(
            f.deletes, 1,
            "cleanup retried Delete on a recreated foreign tuple"
        );
        assert_eq!(f.routes, vec![own]);
        assert!(result.unwrap_err().starts_with("ROUTE_OWNER_CHANGED"));
    }

    #[test]
    fn failed_persistence_with_confirmed_delete_can_discard_live_ownership() {
        let mut f = Fake {
            fail_save_on: Some(2),
            ..Fake::default()
        };
        let mut j = journal();
        assert_eq!(
            install_routes_with_rollback(&mut f, &mut j, &[route("0.0.0.0")]).unwrap_err(),
            "ROUTE_SETUP_ROLLED_BACK: создано 1, отсутствие собственных маршрутов подтверждено; injected disk"
        );
        assert!(f.routes.is_empty());
        assert!(j.entries.is_empty());
        cleanup_routes(&mut f, &mut j).unwrap();
        assert!(f.journal.is_none());
    }
    #[test]
    fn same_luid_route_survives_index_change_but_not_changed_owner_fields() {
        let mut f = Fake::default();
        let mut j = journal();
        install_routes(&mut f, &mut j, &[route("0.0.0.0")]).unwrap();
        f.routes[0].interface_index = 99;
        assert_eq!(route_journal_status(&mut f, &j), "confirmed");
        f.routes[0].protocol = 99;
        assert!(cleanup_routes(&mut f, &mut j)
            .unwrap_err()
            .starts_with("ROUTE_OWNER_CHANGED"));
        assert_eq!(f.deletes, 0);
        f.routes[0].protocol = 3;
        assert!(cleanup_routes(&mut f, &mut j)
            .unwrap_err()
            .starts_with("ROUTE_OWNER_CHANGED"));
        assert_eq!(f.deletes, 0);
        f.routes.clear();
        cleanup_routes(&mut f, &mut j).unwrap();
        assert!(f.routes.is_empty());
        assert!(f.journal.is_none());
    }
    #[test]
    fn route_owner_requires_every_tuple_field_and_exact_interface_alias() {
        let expected = route("0.0.0.0");
        assert!(validate_owned_interface(
            expected.interface_luid,
            expected.interface_luid,
            TUN_INTERFACE_NAME
        )
        .is_ok());
        assert!(validate_owned_interface(
            expected.interface_luid,
            expected.interface_luid + 1,
            TUN_INTERFACE_NAME
        )
        .is_err());
        assert!(validate_owned_interface(
            expected.interface_luid,
            expected.interface_luid,
            "foreign-tun"
        )
        .is_err());
        for mutate in [
            |r: &mut OwnedRoute| r.interface_luid += 1,
            |r: &mut OwnedRoute| r.metric += 1,
            |r: &mut OwnedRoute| r.protocol += 1,
            |r: &mut OwnedRoute| r.prefix += 1,
            |r: &mut OwnedRoute| r.destination = "128.0.0.0".into(),
            |r: &mut OwnedRoute| r.next_hop = "192.0.2.1".into(),
            |r: &mut OwnedRoute| r.interface_index = 0,
        ] {
            let mut changed = expected.clone();
            mutate(&mut changed);
            assert!(!same_owned_route(&expected, &changed));
        }
    }

    #[test]
    fn ready_requires_all_four_routes_on_one_interface_generation() {
        let mut routes = ["0.0.0.0", "128.0.0.0", "::", "8000::"].map(route);
        let mut interface = TunInterfacePlan {
            ipv6_guard: true,
            adapter_dns: true,
        };
        assert!(complete_tun_route_set(&routes, interface));
        assert!(tun_routes_confirmed("confirmed", &routes, Some(interface)));
        assert!(!tun_routes_confirmed(
            "confirmed",
            &routes[..3],
            Some(interface)
        ));
        assert!(!tun_routes_confirmed("missing", &routes, Some(interface)));
        assert!(!tun_routes_confirmed("confirmed", &routes, None));
        assert!(!complete_tun_route_set(&routes[..3], interface));
        routes[2].interface_luid += 1;
        assert!(!complete_tun_route_set(&routes, interface));
        routes[2] = routes[3].clone();
        assert!(!complete_tun_route_set(&routes, interface));
        interface.ipv6_guard = false;
        assert!(complete_tun_route_set(&routes[..2], interface));
        assert!(!complete_tun_route_set(&routes, interface));
        routes[0].metric = 7;
        assert!(!complete_tun_route_set(&routes[..2], interface));
    }
    #[test]
    fn successful_exact_restore_100_cycles_no_foreign_routes_deleted() {
        let mut f = Fake::default();
        let mut foreign = route("0.0.0.0");
        foreign.interface_luid = 15000;
        f.routes.push(foreign.clone());
        for _ in 0..100 {
            let mut j = journal();
            install_routes(&mut f, &mut j, &[route("0.0.0.0"), route("128.0.0.0")]).unwrap();
            cleanup_routes(&mut f, &mut j).unwrap();
            assert_eq!(f.routes, vec![foreign.clone()]);
        }
        assert_eq!(f.creates, 200);
        assert_eq!(f.deletes, 200);
    }
    #[test]
    fn preexisting_and_changed_routes_never_removed() {
        let mut f = Fake::default();
        let r = route("0.0.0.0");
        f.routes.push(r.clone());
        let mut j = journal();
        assert!(install_routes(&mut f, &mut j, std::slice::from_ref(&r)).is_err());
        assert_eq!(f.deletes, 0);
        f.routes.clear();
        install_routes(&mut f, &mut j, &[r]).unwrap();
        f.routes[0].metric = 99;
        assert!(cleanup_routes(&mut f, &mut j).is_err());
        assert_eq!(f.deletes, 0);
        assert!(f.journal.is_some());
    }
    #[test]
    fn partial_failure_rollback_and_delete_retry() {
        let mut f = Fake {
            fail_create: Some(2),
            ..Fake::default()
        };
        let mut j = journal();
        assert!(install_routes(&mut f, &mut j, &[route("0.0.0.0"), route("128.0.0.0")]).is_err());
        f.fail_delete = true;
        assert!(cleanup_routes(&mut f, &mut j).is_err());
        assert_eq!(j.entries.len(), 1);
        f.fail_delete = false;
        cleanup_routes(&mut f, &mut j).unwrap();
        assert!(f.routes.is_empty());
    }
    #[test]
    fn journal_failure_before_mutation_and_uncertain_crash_intent() {
        let mut f = Fake {
            fail_save: true,
            ..Fake::default()
        };
        let mut j = journal();
        assert!(install_routes(&mut f, &mut j, &[route("0.0.0.0")]).is_err());
        assert_eq!(f.creates, 0);
        assert!(
            j.entries.is_empty(),
            "an unsaved intent is not live ownership"
        );
        f.fail_save = false;
        // A *persisted* pre-Create intent from an interrupted older attempt
        // is a different state from the failed-save case above.
        j.entries.push(RouteEntry {
            route: route("0.0.0.0"),
            applied: false,
        });
        f.save(&j).unwrap();
        f.routes.push(route("0.0.0.0"));
        assert!(cleanup_routes(&mut f, &mut j).is_err());
        assert_eq!(f.deletes, 0);
        let mut invalid = route("8.8.8.8");
        invalid.prefix = 32;
        assert!(!valid_owned_route(&invalid));
    }
}
