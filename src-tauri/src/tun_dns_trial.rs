//! Lab-only DNS policy for the lifetime of an owned Full/Exclude core.
//! No allow rules, driver, DNS configuration writes or persistent WFP objects.
use super::{
    current_physical_binding, same_tun_physical_binding, DefaultRouteSnapshot, TunInterfacePlan,
};
use std::net::IpAddr;
use std::ptr::{null, null_mut};
use windows_sys::core::GUID;
use windows_sys::Win32::{
    Foundation::HANDLE, NetworkManagement::WindowsFilteringPlatform::*,
    System::Rpc::RPC_C_AUTHN_WINNT,
};

fn connect_layer(ip: IpAddr) -> GUID {
    match ip {
        IpAddr::V4(_) => FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        IpAddr::V6(_) => FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    }
}
const SUB: GUID = GUID::from_u128(0x49cbc636_db75_4a75_96c5_c83524278a35);
const KEYS: u128 = 0x49cbc636_db75_4a75_96c5_c83524278a40;
const MAX_SERVERS: usize = 8;
const INVALID: &str = "TUN_DNS_SCOPE_UNCONFIRMED";

#[derive(Debug, PartialEq, Eq)]
struct Scope {
    index: u32,
    luid: u64,
    resolvers: Vec<IpAddr>,
}

fn scope(
    plan: Option<TunInterfacePlan>,
    route: Option<&DefaultRouteSnapshot>,
) -> Result<Option<Scope>, String> {
    if !plan.is_some_and(|p| p.adapter_dns) {
        return Ok(None);
    }
    let route = route.ok_or(INVALID)?;
    if route.interface_index == 0 || route.interface_luid == 0 {
        return Err(INVALID.into());
    }
    let mut resolvers = Vec::new();
    for dns in &route.dns_servers {
        let ip: IpAddr = dns.parse().map_err(|_| INVALID)?;
        // A Windows IPv4-only application can still resolve A and AAAA through
        // a link-local IPv6 DNS server. Its zone is the physical LUID below.
        let local_dns = match ip {
            IpAddr::V4(a) => a.is_private(),
            IpAddr::V6(a) => a.segments()[0] & 0xffc0 == 0xfe80, // fe80::/10
        };
        if local_dns && !resolvers.contains(&ip) {
            if resolvers.len() == MAX_SERVERS {
                return Err(INVALID.into());
            }
            resolvers.push(ip);
        }
    }
    resolvers.sort_unstable();
    Ok(Some(Scope {
        index: route.interface_index,
        luid: route.interface_luid,
        resolvers,
    }))
}

fn match_guid(a: GUID, b: GUID) -> bool {
    (a.data1, a.data2, a.data3, a.data4) == (b.data1, b.data2, b.data3, b.data4)
}

fn rule_conditions(
    luid: &mut u64,
    server: IpAddr,
    udp: bool,
    storage: &mut FWP_BYTE_ARRAY16,
) -> [FWPM_FILTER_CONDITION0; 4] {
    let equal = |field, ty, val| FWPM_FILTER_CONDITION0 {
        fieldKey: field,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: ty,
            Anonymous: val,
        },
    };
    let remote = match server {
        IpAddr::V4(ip) => equal(
            FWPM_CONDITION_IP_REMOTE_ADDRESS,
            FWP_UINT32,
            FWP_CONDITION_VALUE0_0 {
                uint32: u32::from(ip),
            },
        ),
        IpAddr::V6(ip) => {
            storage.byteArray16 = ip.octets();
            equal(
                FWPM_CONDITION_IP_REMOTE_ADDRESS,
                FWP_BYTE_ARRAY16_TYPE,
                FWP_CONDITION_VALUE0_0 {
                    byteArray16: storage,
                },
            )
        }
    };
    [
        equal(
            FWPM_CONDITION_IP_LOCAL_INTERFACE,
            FWP_UINT64,
            FWP_CONDITION_VALUE0_0 { uint64: luid },
        ),
        remote,
        equal(
            FWPM_CONDITION_IP_PROTOCOL,
            FWP_UINT8,
            FWP_CONDITION_VALUE0_0 {
                uint8: if udp { 17 } else { 6 },
            },
        ),
        equal(
            FWPM_CONDITION_IP_REMOTE_PORT,
            FWP_UINT16,
            FWP_CONDITION_VALUE0_0 { uint16: 53 },
        ),
    ]
}

fn check(code: u32, stage: &str) -> Result<(), String> {
    if code == 0 {
        Ok(())
    } else {
        Err(format!("TUN_DNS_POLICY_{stage}: {code}"))
    }
}

// The session belongs to the desktop process. Moving OwnedXrayProcess into a
// pending-stop slot retains it, including after releasing the executable lease.
pub(crate) struct Guard {
    engine: HANDLE,
    active: Scope,
    ids: Vec<u64>,
}

// SAFETY: one owner. A BFE session handle is not apartment- or thread-bound.
// No handle is inherited by Xray or used by overlapping transactions.
unsafe impl Send for Guard {}
impl Drop for Guard {
    fn drop(&mut self) {
        if self.engine.is_null() {
            return;
        }
        // A dynamic close also aborts any unfinished transaction.
        unsafe {
            FwpmEngineClose0(self.engine);
        }
    }
}

impl Guard {
    #[cfg(test)]
    pub(crate) fn inert() -> Self {
        // No real engine, rules, or network activity in unit tests.
        Self {
            engine: null_mut(),
            active: Scope {
                index: 7,
                luid: 0x100000005,
                resolvers: vec![IpAddr::from([10, 1, 1, 2])],
            },
            ids: Vec::new(),
        }
    }

    fn open(active: Scope) -> Result<Self, String> {
        // SAFETY: all-zero defaults are documented for unused WFP fields.
        let mut session: FWPM_SESSION0 = unsafe { std::mem::zeroed() };
        session.flags = FWPM_SESSION_FLAG_DYNAMIC;
        session.txnWaitTimeoutInMSec = 1500;
        let mut handle = null_mut();
        check(
            unsafe { FwpmEngineOpen0(null(), RPC_C_AUTHN_WINNT, null(), &session, &mut handle) },
            "OPEN",
        )?;
        if handle.is_null() {
            return Err(INVALID.into());
        }
        let mut guard = Self {
            engine: handle,
            active,
            ids: Vec::new(),
        };
        check(unsafe { FwpmTransactionBegin0(handle, 0) }, "BEGIN")?;
        guard.install()?;
        check(unsafe { FwpmTransactionCommit0(handle) }, "COMMIT")?;
        guard.verify()?;
        Ok(guard)
    }

    fn install(&mut self) -> Result<(), String> {
        let mut name: Vec<u16> = "VKarmani DNS trial\0".encode_utf16().collect();
        let mut sub: FWPM_SUBLAYER0 = unsafe { std::mem::zeroed() };
        sub.subLayerKey = SUB;
        sub.displayData.name = name.as_mut_ptr();
        sub.weight = 0x100;
        // A collision is a startup failure. Never open or replace a foreign object.
        check(
            unsafe { FwpmSubLayerAdd0(self.engine, &sub, null_mut()) },
            "SUBLAYER",
        )?;
        self.ids = Self::rules(self.engine, &self.active)?;
        Ok(())
    }

    fn rules(engine: HANDLE, active: &Scope) -> Result<Vec<u64>, String> {
        let mut name: Vec<u16> = "VKarmani DNS trial\0".encode_utf16().collect();
        let mut ids = Vec::new();
        for &ip in &active.resolvers {
            for udp in [true, false] {
                let mut luid = active.luid;
                let mut storage = FWP_BYTE_ARRAY16 {
                    byteArray16: [0; 16],
                };
                let mut fields = rule_conditions(&mut luid, ip, udp, &mut storage);
                let mut filter: FWPM_FILTER0 = unsafe { std::mem::zeroed() };
                filter.filterKey = GUID::from_u128(KEYS + ids.len() as u128);
                filter.displayData.name = name.as_mut_ptr();
                filter.layerKey = connect_layer(ip);
                filter.subLayerKey = SUB;
                filter.action.r#type = FWP_ACTION_BLOCK;
                filter.filterCondition = fields.as_mut_ptr();
                filter.numFilterConditions = fields.len() as u32;
                let mut id = 0;
                // SAFETY: name, conditions, IPv6 bytes and LUID live through the synchronous RPC.
                check(
                    unsafe { FwpmFilterAdd0(engine, &filter, null_mut(), &mut id) },
                    "ADD",
                )?;
                if id == 0 || ids.contains(&id) {
                    return Err(INVALID.into());
                }
                ids.push(id);
            }
        }
        Ok(ids)
    }

    fn verify(&self) -> Result<(), String> {
        if self.ids.len() != 2 * self.active.resolvers.len() {
            return Err(INVALID.into());
        }
        for (i, &id) in self.ids.iter().enumerate() {
            let mut raw = null_mut();
            check(
                unsafe { FwpmFilterGetById0(self.engine, id, &mut raw) },
                "READ",
            )?;
            // SAFETY: successful get returns engine-owned memory, released once
            // before returning on both match and mismatch.
            let f = unsafe { raw.as_ref() }.ok_or(INVALID)?;
            let ok = f.filterId == id
                && match_guid(f.filterKey, GUID::from_u128(KEYS + i as u128))
                && match_guid(f.layerKey, connect_layer(self.active.resolvers[i / 2]))
                && match_guid(f.subLayerKey, SUB)
                && f.flags & (FWPM_FILTER_FLAG_DISABLED | FWPM_FILTER_FLAG_PERSISTENT) == 0
                && f.action.r#type == FWP_ACTION_BLOCK
                && f.numFilterConditions == 4;
            unsafe {
                FwpmFreeMemory0(&mut raw.cast());
            }
            if !ok {
                return Err(INVALID.into());
            }
        }
        Ok(())
    }
}

// The return path cannot report success on a failed normal close. Never retry
// a raw RPC handle after closing it. Drop covers cancellation and partial opens.
pub(crate) fn release(slot: &mut Option<Guard>) -> Result<(), String> {
    if let Some(mut guard) = slot.take() {
        let handle = std::mem::replace(&mut guard.engine, null_mut());
        if !handle.is_null() {
            check(unsafe { FwpmEngineClose0(handle) }, "CLOSE")?;
        }
    }
    Ok(())
}

fn desired(
    plan: Option<TunInterfacePlan>,
    route: &DefaultRouteSnapshot,
) -> Result<Option<Scope>, String> {
    Ok(scope(plan, Some(route))?.filter(|s| !s.resolvers.is_empty()))
}

// Only a changed DNS list on the same physical path gets here. An unrelated
// policy, a new link, or a stale adapter must never reuse the current filters.
pub(crate) fn refresh(
    slot: &mut Option<Guard>,
    plan: Option<TunInterfacePlan>,
    snapshot: &DefaultRouteSnapshot,
) -> Result<(), String> {
    let Some(wanted) = desired(plan, snapshot)? else {
        return release(slot);
    };
    if let Some(guard) = slot {
        if guard.active == wanted {
            return Ok(());
        }
        if (guard.active.index, guard.active.luid) != (wanted.index, wanted.luid) {
            return Err(INVALID.into());
        }
        // Retarget only this dynamic session's rules in a single transaction.
        guard.verify()?;
        check(unsafe { FwpmTransactionBegin0(guard.engine, 0) }, "BEGIN")?;
        let replace = || {
            for id in &guard.ids {
                check(
                    unsafe { FwpmFilterDeleteById0(guard.engine, *id) },
                    "REMOVE",
                )?;
            }
            let ids = Guard::rules(guard.engine, &wanted)?;
            check(unsafe { FwpmTransactionCommit0(guard.engine) }, "COMMIT")?;
            Ok::<_, String>(ids)
        };
        match replace() {
            Ok(ids) => {
                guard.active = wanted;
                guard.ids = ids;
                guard.verify()
            }
            Err(error) => {
                // Even if abort fails, a subsequent dynamic close ends the transaction.
                unsafe {
                    FwpmTransactionAbort0(guard.engine);
                }
                Err(error)
            }
        }
    } else {
        *slot = Some(Guard::open(wanted)?);
        Ok(())
    }
}

pub(crate) fn arm(
    plan: Option<TunInterfacePlan>,
    expected: Option<&DefaultRouteSnapshot>,
    mut previous: Option<Guard>,
) -> Result<Option<Guard>, String> {
    let Some(wanted) = scope(plan, expected)? else {
        return Ok(None);
    };
    let now = current_physical_binding()?;
    if !expected.is_some_and(|e| same_tun_physical_binding(e, &now))
        || scope(plan, Some(&now))?.as_ref() != Some(&wanted)
    {
        return Err(INVALID.into());
    }
    if let Some(guard) = previous.as_ref() {
        if guard.active == wanted {
            guard.verify()?;
            return Ok(previous);
        }
    }
    release(&mut previous)?;
    if wanted.resolvers.is_empty() {
        return Ok(None);
    }
    Guard::open(wanted).map(Some)
}

pub(crate) fn confirm(
    guard: Option<&Guard>,
    plan: Option<TunInterfacePlan>,
    now: &DefaultRouteSnapshot,
) -> Result<(), String> {
    let desired = desired(plan, now)?;
    if guard.map(|g| &g.active) != desired.as_ref() {
        return Err(INVALID.into());
    }
    if let Some(g) = guard {
        g.verify()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn route(ips: &[&str]) -> DefaultRouteSnapshot {
        DefaultRouteSnapshot {
            interface_index: 7,
            interface_luid: 0x100000005,
            interface_alias: "fixture".into(),
            source_ip: "10.1.1.1".into(),
            next_hop: "10.1.1.2".into(),
            dns_servers: ips.iter().map(|s| (*s).to_string()).collect(),
        }
    }
    const VPN: Option<TunInterfacePlan> = Some(TunInterfacePlan {
        ipv6_guard: true,
        adapter_dns: true,
    });

    #[test]
    fn proxy_and_selected_skip_policy_and_require_no_snapshot() {
        assert_eq!(scope(None, None).unwrap(), None);
        let selected = Some(TunInterfacePlan {
            ipv6_guard: true,
            adapter_dns: false,
        });
        assert_eq!(scope(selected, None).unwrap(), None);
        assert!(arm(None, None, None).unwrap().is_none());
        assert!(arm(selected, None, None).unwrap().is_none());
    }
    #[test]
    fn selected_lan_resolvers_are_exact_and_deduplicated() {
        let r = route(&[
            "192.168.3.4",
            "10.8.0.5",
            "172.16.0.1",
            "172.16.0.1",
            "172.32.0.1",
            "::1",
            "fc00::1",
            "1.1.1.1",
            "127.0.0.1",
            "0.0.0.0",
            "169.254.1.2",
        ]);
        let p = scope(VPN, Some(&r)).unwrap().unwrap();
        assert_eq!(p.index, 7);
        assert_eq!(
            p.resolvers,
            ["10.8.0.5", "172.16.0.1", "192.168.3.4"].map(|v| v.parse::<IpAddr>().unwrap())
        );
        assert!(confirm(None, VPN, &r).is_err());
        assert!(confirm(None, VPN, &route(&["8.8.8.8"])).is_ok());
    }
    #[test]
    fn missing_invalid_or_excessive_scope_is_rejected() {
        let mut r = route(&["10.1.2.3"]);
        assert!(scope(VPN, None).is_err());
        r.interface_luid = 0;
        assert!(scope(VPN, Some(&r)).is_err());
        assert!(scope(VPN, Some(&route(&["malformed"]))).is_err());
        let mut r = route(&[]);
        r.dns_servers = (1..=9).map(|i| format!("10.0.0.{i}")).collect();
        assert!(scope(VPN, Some(&r)).is_err());
        r.dns_servers.pop();
        assert_eq!(scope(VPN, Some(&r)).unwrap().unwrap().resolvers.len(), 8);
    }
    #[test]
    fn trial_refresh_compares_dns_independently_of_the_physical_path() {
        let a = route(&["10.1.1.2", "10.1.1.2", "8.8.8.8"]);
        let b = route(&["10.1.1.3"]);
        assert!(same_tun_physical_binding(&a, &b));
        assert_ne!(desired(VPN, &a).unwrap(), desired(VPN, &b).unwrap());
        let mut slot = Some(Guard::inert());
        refresh(&mut slot, VPN, &a).unwrap();
        assert!(slot.is_some());
        // Losing the sole private resolver releases the guard, even when the
        // physical binding itself is unchanged.
        refresh(&mut slot, VPN, &route(&["8.8.8.8"])).unwrap();
        assert!(slot.is_none());
        let mut slot = Some(Guard::inert());
        let mut moved = route(&["10.1.1.3"]);
        moved.interface_luid += 1;
        assert!(refresh(&mut slot, VPN, &moved).is_err());
        assert_eq!(slot.unwrap().active, desired(VPN, &a).unwrap().unwrap());
    }

    #[test]
    fn trial_covers_link_local_dns_on_the_physical_nic_even_on_ipv4_only_tun() {
        let nic = route(&["fe80::a", "10.1.1.2", "fe80::a", "fe80::8", "2001:db8::8"]);
        let rule = desired(VPN, &nic).unwrap().unwrap();
        let endpoints: Vec<_> = rule.resolvers.iter().map(ToString::to_string).collect();
        assert_eq!(endpoints, ["10.1.1.2", "fe80::8", "fe80::a"]);
        assert_eq!(rule.luid, nic.interface_luid);
        assert!(desired(VPN, &route(&["fe80::1"])).unwrap().is_some());
        assert!(desired(None, &nic).unwrap().is_none());
        let selected = Some(TunInterfacePlan {
            adapter_dns: false,
            ipv6_guard: true,
        });
        assert!(desired(selected, &nic).unwrap().is_none());
    }

    #[test]
    fn outbound_dns_link_local_rule_matches_exact_ipv6_bytes_port_and_luid() {
        let v6 = "fe80::a5:601:203:f0".parse::<std::net::Ipv6Addr>().unwrap();
        let server = IpAddr::V6(v6);
        assert!(match_guid(
            connect_layer(server),
            FWPM_LAYER_ALE_AUTH_CONNECT_V6
        ));
        for udp in [false, true] {
            let mut luid = 0x1234_5678_9abc_def0;
            let mut storage = FWP_BYTE_ARRAY16 {
                byteArray16: [0; 16],
            };
            let fields = rule_conditions(&mut luid, server, udp, &mut storage);
            for (field, (key, ty)) in fields.iter().zip([
                (FWPM_CONDITION_IP_LOCAL_INTERFACE, FWP_UINT64),
                (FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_BYTE_ARRAY16_TYPE),
                (FWPM_CONDITION_IP_PROTOCOL, FWP_UINT8),
                (FWPM_CONDITION_IP_REMOTE_PORT, FWP_UINT16),
            ]) {
                assert!(match_guid(field.fieldKey, key));
                assert_eq!(field.matchType, FWP_MATCH_EQUAL);
                assert_eq!(field.conditionValue.r#type, ty);
            }
            // SAFETY: union tags were checked above, both backing values are in scope.
            unsafe {
                assert_eq!(
                    *fields[0].conditionValue.Anonymous.uint64,
                    0x1234_5678_9abc_def0
                );
                assert_eq!(
                    (*fields[1].conditionValue.Anonymous.byteArray16).byteArray16,
                    v6.octets()
                );
                assert_eq!(
                    fields[2].conditionValue.Anonymous.uint8,
                    if udp { 17 } else { 6 }
                );
                assert_eq!(fields[3].conditionValue.Anonymous.uint16, 53);
            }
        }
        let mut r = route(&["fe80::1"]);
        r.dns_servers.extend((1..=8).map(|i| format!("10.0.0.{i}")));
        assert!(scope(VPN, Some(&r)).is_err());
    }

    #[test]
    fn outbound_dns_rule_has_no_wildcards() {
        for udp in [false, true] {
            let mut luid = 0x100000005;
            let mut storage = FWP_BYTE_ARRAY16 {
                byteArray16: [0; 16],
            };
            let ip = IpAddr::from([192, 168, 2, 1]);
            assert!(match_guid(
                connect_layer(ip),
                FWPM_LAYER_ALE_AUTH_CONNECT_V4
            ));
            let fields = rule_conditions(&mut luid, ip, udp, &mut storage);
            for (f, (k, ty)) in fields.iter().zip([
                (FWPM_CONDITION_IP_LOCAL_INTERFACE, FWP_UINT64),
                (FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_UINT32),
                (FWPM_CONDITION_IP_PROTOCOL, FWP_UINT8),
                (FWPM_CONDITION_IP_REMOTE_PORT, FWP_UINT16),
            ]) {
                assert!(match_guid(f.fieldKey, k));
                assert_eq!(f.matchType, FWP_MATCH_EQUAL);
                assert_eq!(f.conditionValue.r#type, ty);
            }
            // SAFETY: union tags were checked above. The original LUID remains live.
            unsafe {
                assert_eq!(*fields[0].conditionValue.Anonymous.uint64, 0x100000005);
                assert_eq!(fields[1].conditionValue.Anonymous.uint32, 0xc0a80201);
                assert_eq!(
                    fields[2].conditionValue.Anonymous.uint8,
                    if udp { 17 } else { 6 }
                );
                assert_eq!(fields[3].conditionValue.Anonymous.uint16, 53);
            }
        }
    }
}
