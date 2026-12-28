//! Lab-only DNS policy for the lifetime of an owned Full/Exclude core.
//! No allow rules, driver, DNS configuration writes or persistent WFP objects.
use super::{
    current_physical_binding, same_tun_physical_binding, DefaultRouteSnapshot, TunInterfacePlan,
};
use std::net::{IpAddr, Ipv4Addr};
use std::ptr::{null, null_mut};
use windows_sys::core::GUID;
use windows_sys::Win32::{
    Foundation::HANDLE, NetworkManagement::WindowsFilteringPlatform::*,
    System::Rpc::RPC_C_AUTHN_WINNT,
};

const LAYER: GUID = FWPM_LAYER_ALE_AUTH_CONNECT_V4;
const SUB: GUID = GUID::from_u128(0x49cbc636_db75_4a75_96c5_c83524278a35);
const KEYS: u128 = 0x49cbc636_db75_4a75_96c5_c83524278a40;
const MAX_SERVERS: usize = 8;
const INVALID: &str = "TUN_DNS_SCOPE_UNCONFIRMED";

#[derive(Debug, PartialEq, Eq)]
struct Scope {
    index: u32,
    luid: u64,
    resolvers: Vec<Ipv4Addr>,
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
        if let IpAddr::V4(ip) = dns.parse().map_err(|_| INVALID)? {
            if ip.is_private() && !resolvers.contains(&ip) {
                if resolvers.len() == MAX_SERVERS {
                    return Err(INVALID.into());
                }
                resolvers.push(ip);
            }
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

fn rule_conditions(luid: &mut u64, server: Ipv4Addr, udp: bool) -> [FWPM_FILTER_CONDITION0; 4] {
    let equal = |field, ty, val| FWPM_FILTER_CONDITION0 {
        fieldKey: field,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: ty,
            Anonymous: val,
        },
    };
    [
        equal(
            FWPM_CONDITION_IP_LOCAL_INTERFACE,
            FWP_UINT64,
            FWP_CONDITION_VALUE0_0 { uint64: luid },
        ),
        equal(
            FWPM_CONDITION_IP_REMOTE_ADDRESS,
            FWP_UINT32,
            FWP_CONDITION_VALUE0_0 {
                uint32: u32::from(server),
            },
        ),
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
        // A dynamic close also aborts any unfinished transaction.
        unsafe {
            FwpmEngineClose0(self.engine);
        }
    }
}

impl Guard {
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
        for &ip in &self.active.resolvers {
            for udp in [true, false] {
                let mut luid = self.active.luid;
                let mut fields = rule_conditions(&mut luid, ip, udp);
                let mut filter: FWPM_FILTER0 = unsafe { std::mem::zeroed() };
                filter.filterKey = GUID::from_u128(KEYS + self.ids.len() as u128);
                filter.displayData.name = name.as_mut_ptr();
                filter.layerKey = LAYER;
                filter.subLayerKey = SUB;
                filter.action.r#type = FWP_ACTION_BLOCK;
                filter.filterCondition = fields.as_mut_ptr();
                filter.numFilterConditions = fields.len() as u32;
                let mut id = 0;
                // SAFETY: name, conditions and the u64 LUID live through the synchronous RPC.
                check(
                    unsafe { FwpmFilterAdd0(self.engine, &filter, null_mut(), &mut id) },
                    "ADD",
                )?;
                if id == 0 || self.ids.contains(&id) {
                    return Err(INVALID.into());
                }
                self.ids.push(id);
            }
        }
        Ok(())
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
                && match_guid(f.layerKey, LAYER)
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

pub(crate) fn arm(
    plan: Option<TunInterfacePlan>,
    expected: Option<&DefaultRouteSnapshot>,
    previous: Option<Guard>,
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
    if let Some(guard) = previous {
        if guard.active == wanted {
            guard.verify()?;
            return Ok(Some(guard));
        }
        // Replacement follows confirmed old child exit and route retirement.
        // Release only this session before installing a changed scope.
    }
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
    let desired = scope(plan, Some(now))?.filter(|s| !s.resolvers.is_empty());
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
            ["10.8.0.5", "172.16.0.1", "192.168.3.4"].map(|v| v.parse::<Ipv4Addr>().unwrap())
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
    fn outbound_dns_rule_has_no_wildcards() {
        for udp in [false, true] {
            let mut luid = 0x100000005;
            let fields = rule_conditions(&mut luid, Ipv4Addr::new(192, 168, 2, 1), udp);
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
