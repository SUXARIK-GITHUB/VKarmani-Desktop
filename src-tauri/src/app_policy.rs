use super::*;
#[cfg(target_os = "windows")]
mod native_services;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct WindowsServiceInfo {
    pub(crate) name: String,
    pub(crate) display_name: String,
    pub(crate) exe_path: String,
    pub(crate) process_id: u32,
    pub(crate) state: String,
    #[serde(default)]
    service_type: String,
    #[serde(default)]
    pub(crate) supported: bool,
    #[serde(default)]
    pub(crate) reason: Option<String>,
}
fn classify_services(mut services: Vec<WindowsServiceInfo>) -> Vec<WindowsServiceInfo> {
    let mut paths = std::collections::HashMap::<String, usize>::new();
    let mut pids = std::collections::HashMap::<u32, usize>::new();
    for service in &services {
        let key = normalize_process_match(&service.exe_path)
            .unwrap_or_default()
            .to_lowercase();
        *paths.entry(key).or_default() += 1;
        if service.process_id != 0 {
            *pids.entry(service.process_id).or_default() += 1;
        }
    }
    for service in &mut services {
        let key = normalize_process_match(&service.exe_path)
            .unwrap_or_default()
            .to_lowercase();
        let file = key.rsplit('/').next().unwrap_or_default();
        let own_process = service.service_type.eq_ignore_ascii_case("Own Process");
        let shared_pid = pids
            .get(&service.process_id)
            .is_some_and(|count| *count > 1);
        let shared_exe = paths.get(&key).is_some_and(|count| *count > 1);
        service.supported = own_process
            && !shared_pid
            && !shared_exe
            && !matches!(file, "svchost.exe" | "services.exe")
            && validate_app_identity(&service.exe_path).is_ok();
        service.reason = if service.supported {
            None
        } else {
            Some("SERVICE_SHARED_OR_UNSUPPORTED".into())
        };
    }
    services
}
pub(crate) fn service_inventory() -> Result<Vec<WindowsServiceInfo>, String> {
    #[cfg(target_os = "windows")]
    {
        native_services::enumerate().map(classify_services)
    }
    #[cfg(not(target_os = "windows"))]
    {
        Err("Windows services unavailable".into())
    }
}
#[tauri::command]
pub(crate) async fn list_windows_services() -> Result<Vec<WindowsServiceInfo>, String> {
    tauri::async_runtime::spawn_blocking(service_inventory)
        .await
        .map_err(|_| "Service inventory interrupted".to_string())?
}

fn validate_app_identity(value: &str) -> Result<String, String> {
    let executable = extract_executable_value(value)?.replace('\\', "/");
    if executable.is_empty()
        || !executable.to_lowercase().ends_with(".exe")
        || executable.contains(['*', '?', '<', '>', '|', '"', '%'])
        || (!executable.contains('/') && executable.contains(':'))
        || executable
            .split('/')
            .any(|s| s.is_empty() || matches!(s, "." | "..") || s.ends_with(['.', ' ']))
    {
        return Err("RULE_INVALID: expected exe name or absolute Windows exe path".into());
    }
    if executable.contains('/')
        && (executable.len() < 4
            || !executable.as_bytes()[0].is_ascii_alphabetic()
            || !executable[1..].starts_with(":/")
            || executable[2..].contains(':'))
    {
        return Err("RULE_INVALID: absolute Windows path required".into());
    }
    Ok(executable)
}
fn policy_error(index: usize, entry: &SplitTunnelEntryPayload, reason: &str) -> String {
    // Only a bounded basename is exposed, never a private absolute path/config.
    let value = entry.value.replace('\\', "/");
    let identity = value.rsplit('/').next().unwrap_or("[invalid]");
    let identity = if identity.chars().count() <= 64
        && identity
            .chars()
            .all(|c| c.is_alphanumeric() || "_. -".contains(c))
    {
        identity
    } else {
        "[invalid]"
    };
    format!(
        "{reason}; rule #{}; target={}; identity={identity}",
        index + 1,
        if entry.kind == "service" {
            "service"
        } else {
            "application"
        }
    )
}

fn identities_overlap(left: &str, right: &str) -> bool {
    let (left, right) = (left.to_lowercase(), right.to_lowercase());
    left == right
        || ((!left.contains('/') || !right.contains('/'))
            && left.rsplit('/').next() == right.rsplit('/').next())
}
pub(crate) fn build_policy_plan(
    entries: &[SplitTunnelEntryPayload],
    services: &[WindowsServiceInfo],
) -> Result<SplitTunnelRulePlan, String> {
    if entries.len() > 256 {
        return Err("RULE_LIMIT: maximum256 rules".into());
    }
    let mut plan = SplitTunnelRulePlan {
        process_matches: vec![],
        direct_process_matches: vec![],
        resolved_apps: 0,
        resolved_services: 0,
        skipped_notes: vec![],
        default_vpn: false,
    };
    let mut identities: Vec<(String, String)> = vec![];
    for (index, entry) in entries
        .iter()
        .enumerate()
        .filter(|(_, entry)| entry.enabled)
    {
        let policy = entry.policy.as_deref().unwrap_or("VPN");
        if !matches!(policy, "VPN" | "DIRECT") {
            return Err(policy_error(index, entry, "RULE_POLICY_UNSUPPORTED"));
        }
        let identity = match entry.kind.as_str() {
            "app" => {
                validate_app_identity(&entry.value).map_err(|e| policy_error(index, entry, &e))?
            }
            "service" => {
                if entry.value.len() > 256 || entry.value.chars().any(char::is_control) {
                    return Err(policy_error(
                        index,
                        entry,
                        "RULE_INVALID: invalid service identity",
                    ));
                }
                let service = services
                    .iter()
                    .find(|s| s.name.eq_ignore_ascii_case(entry.value.trim()))
                    .ok_or_else(|| policy_error(index, entry, "SERVICE_NOT_FOUND"))?;
                if !service.supported {
                    return Err(policy_error(
                        index,
                        entry,
                        "SERVICE_SHARED_OR_UNSUPPORTED: service-aware routing unavailable",
                    ));
                }
                validate_app_identity(&service.exe_path)
                    .map_err(|e| policy_error(index, entry, &e))?
            }
            _ => return Err(policy_error(index, entry, "RULE_TARGET_UNSUPPORTED")),
        };
        if identities.iter().any(|(other, other_policy)| {
            other_policy != policy && identities_overlap(other, &identity)
        }) {
            return Err("RULE_CONFLICT: overlapping VPN/DIRECT identities".into());
        }
        if identities
            .iter()
            .any(|(other, _)| other.eq_ignore_ascii_case(&identity))
        {
            continue;
        }
        identities.push((identity.clone(), policy.into()));
        let target = if policy == "DIRECT" {
            &mut plan.direct_process_matches
        } else {
            &mut plan.process_matches
        };
        for candidate in process_match_candidates(&identity) {
            push_unique_process_match(target, candidate);
        }
        if entry.kind == "app" {
            plan.resolved_apps += 1;
        } else {
            plan.resolved_services += 1;
        }
    }
    Ok(plan)
}
pub(crate) fn active_policy_entries(
    entries: &[SplitTunnelEntryPayload],
    mode: &str,
) -> Result<Vec<SplitTunnelEntryPayload>, String> {
    if !matches!(mode, "all" | "selected" | "exclude") {
        return Err("RULE_MODE_UNSUPPORTED".into());
    }
    Ok(entries
        .iter()
        .filter(|e| {
            e.enabled
                && (mode == "selected" || e.policy.as_deref() != Some("VPN") && e.policy.is_some())
        })
        .cloned()
        .collect())
}
pub(crate) fn ensure_tun_process_enforcement(
    network_mode: Option<&str>,
    policy_mode: Option<&str>,
    entries: &[SplitTunnelEntryPayload],
) -> Result<(), String> {
    if !network_mode.is_some_and(|mode| mode.eq_ignore_ascii_case("tun")) {
        return Ok(());
    }
    let mode = policy_mode.unwrap_or("selected");
    let active = active_policy_entries(entries, mode)?;
    // Owner-authorized process-based split tunneling, not OS-level isolation.
    // Keep validation; Xray lookup misses can still take the configured fallback.
    if mode == "selected"
        && !active
            .iter()
            .any(|e| e.policy.as_deref().unwrap_or("VPN") == "VPN")
    {
        return Err(
            "RULE_SELECTION_EMPTY: selected mode requires an active VPN application/service".into(),
        );
    }
    Ok(())
}
pub(crate) fn ensure_tun_process_admission(
    network_mode: Option<&str>,
    policy_mode: Option<&str>,
    entries: &[SplitTunnelEntryPayload],
) -> Result<(), String> {
    ensure_tun_process_enforcement(network_mode, policy_mode, entries)
}

/// Pure release-binary acceptance probe: no AppHandle, storage, core or OS routes.
pub(crate) fn verify_production_tun_admission(config: &tauri::Config) -> Result<Value, String> {
    if cfg!(debug_assertions) || config.identifier != "com.vkarmani.desktop" || local_test_build() {
        return Err("STANDARD_RELEASE_BUILD_REQUIRED".into());
    }
    validate_local_test_config(config)?;
    #[derive(serde::Deserialize)]
    struct Case {
        name: String,
        mode: String,
        entries: Vec<SplitTunnelEntryPayload>,
        blocked: bool,
    }
    let cases: Vec<Case> = serde_json::from_str(include_str!(
        "../../tests/fixtures/policies/tun-admission.json"
    ))
    .map_err(|_| "TUN_ACCEPTANCE_FIXTURE_INVALID")?;
    for case in &cases {
        if ensure_tun_process_admission(Some("tun"), Some(&case.mode), &case.entries).is_err()
            != case.blocked
        {
            return Err(format!("TUN_ACCEPTANCE_FAILED: {}", case.name));
        }
    }
    let unknown_service = SplitTunnelEntryPayload {
        kind: "service".into(),
        value: "MissingSyntheticService".into(),
        enabled: true,
        policy: Some("VPN".into()),
    };
    if build_policy_plan(&[unknown_service], &[]).is_ok()
        || ensure_tun_process_admission(Some("tun"), Some("invalid"), &[]).is_ok()
    {
        return Err("TUN_ACCEPTANCE_NEGATIVE_FAILED".into());
    }
    Ok(json!({"status":"PASS","identifier":config.identifier,
        "version":env!("CARGO_PKG_VERSION"),"debugAssertions":cfg!(debug_assertions),
        "localTest":local_test_build(),"policyCases":cases.len(),
        "invalidModeAndUnknownServiceRejected":true,"networkMutated":false}))
}
pub(crate) fn build_split_tunnel_rule_plan_for_mode(
    entries: &[SplitTunnelEntryPayload],
    mode: &str,
) -> Result<SplitTunnelRulePlan, String> {
    let active = active_policy_entries(entries, mode)?;
    let services = if active.iter().any(|e| e.kind == "service") {
        service_inventory()?
    } else {
        vec![]
    };
    let mut plan = build_policy_plan(&active, &services)?;
    if mode == "selected" && plan.process_matches.is_empty() {
        return Err("RULE_SELECTION_EMPTY: selected mode requires an active VPN application/service; choose all applications for ordinary TUN".into());
    }
    plan.default_vpn = mode != "selected";
    Ok(plan)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn entry(value: &str, policy: &str) -> SplitTunnelEntryPayload {
        SplitTunnelEntryPayload {
            kind: "app".into(),
            value: value.into(),
            enabled: true,
            policy: Some(policy.into()),
        }
    }
    #[test]
    fn tun_admission_shared_fixture_matches_frontend_without_process_lookup() {
        #[derive(serde::Deserialize)]
        struct Case {
            name: String,
            mode: String,
            entries: Vec<SplitTunnelEntryPayload>,
            blocked: bool,
        }
        let cases: Vec<Case> = serde_json::from_str(include_str!(
            "../../tests/fixtures/policies/tun-admission.json"
        ))
        .unwrap();
        for case in cases {
            let before = serde_json::to_value(&case.entries).unwrap();
            assert_eq!(
                ensure_tun_process_enforcement(Some("tun"), Some(&case.mode), &case.entries)
                    .is_err(),
                case.blocked,
                "{}",
                case.name
            );
            assert!(
                ensure_tun_process_enforcement(Some("proxy"), Some(&case.mode), &case.entries)
                    .is_ok()
            );
            assert_eq!(serde_json::to_value(&case.entries).unwrap(), before);
        }
    }
    #[test]
    fn native_admission_allows_process_policies_but_keeps_empty_selected_refusal() {
        for entries in [vec![], vec![entry("app.exe", "DIRECT")]] {
            assert!(
                ensure_tun_process_enforcement(Some("tun"), Some("selected"), &entries)
                    .unwrap_err()
                    .starts_with("RULE_SELECTION_EMPTY")
            );
        }
        for mode in ["all", "exclude"] {
            assert!(ensure_tun_process_enforcement(Some("tun"), Some(mode), &[]).is_ok());
            assert!(ensure_tun_process_enforcement(
                Some("TUN"),
                Some(mode),
                &[entry("app.exe", "VPN")]
            )
            .is_ok());
            for kind in ["app", "service"] {
                let mut direct = entry("private-target", "DIRECT");
                direct.kind = kind.into();
                assert!(
                    ensure_tun_process_enforcement(Some("tun"), Some(mode), &[direct.clone()])
                        .is_ok()
                );
                direct.enabled = false;
                assert!(ensure_tun_process_enforcement(Some("tun"), Some(mode), &[direct]).is_ok());
            }
        }
        assert!(ensure_tun_process_enforcement(Some("tun"), None, &[]).is_err());
        assert!(
            ensure_tun_process_enforcement(Some("tun"), None, &[entry("app.exe", "VPN")]).is_ok()
        );
        assert!(ensure_tun_process_enforcement(Some("tun"), Some("invalid"), &[]).is_err());
        assert!(ensure_tun_process_enforcement(
            Some("proxy"),
            Some("selected"),
            &[entry("app.exe", "VPN")]
        )
        .is_ok());
    }
    #[test]
    fn production_admission_keeps_modes_rules_and_empty_selection_without_test_flags() {
        let entries = vec![
            entry("C:/A/app.exe", "VPN"),
            entry("D:/B/app.exe", "DIRECT"),
        ];
        let before = serde_json::to_value(&entries).unwrap();
        for mode in ["all", "selected", "exclude"] {
            assert!(ensure_tun_process_admission(Some("tun"), Some(mode), &entries).is_ok());
        }
        assert!(
            ensure_tun_process_admission(Some("tun"), Some("selected"), &[])
                .unwrap_err()
                .starts_with("RULE_SELECTION_EMPTY")
        );
        assert!(ensure_tun_process_admission(Some("tun"), Some("wrong"), &entries).is_err());
        assert_eq!(serde_json::to_value(&entries).unwrap(), before);
    }
    #[test]
    fn production_binary_probe_requires_standard_release_configuration() {
        let mut config: tauri::Config =
            serde_json::from_str(include_str!("../tauri.conf.json")).unwrap();
        if cfg!(debug_assertions) {
            assert!(verify_production_tun_admission(&config).is_err());
        } else {
            assert_eq!(
                verify_production_tun_admission(&config).unwrap()["status"],
                "PASS"
            );
        }
        config.identifier = LOCAL_TEST_ID.into();
        assert!(verify_production_tun_admission(&config).is_err());
    }
    fn service(name: &str, exe: &str, pid: u32, kind: &str) -> WindowsServiceInfo {
        WindowsServiceInfo {
            name: name.into(),
            display_name: name.into(),
            exe_path: exe.into(),
            process_id: pid,
            state: "Running".into(),
            service_type: kind.into(),
            supported: false,
            reason: None,
        }
    }
    #[test]
    fn updater_identity_keeps_arguments_out_of_the_windows_process_plan() {
        let updater = "D:/Программы, Team/Update.exe";
        for command in [
            r#""D:\Программы, Team\Update.exe" --processStart "App.exe Team\Discord.exe""#,
            r#"D:\Программы, Team\Update.exe --processStart "D:\App.exe Team\Discord.exe""#,
            r#"D:\Программы, Team\Update.exe /processStart Discord.exe"#,
            r#"D:\Программы, Team\Update.exe --processStart Discord.exe"#,
            r#"D:\Программы, Team\Update.exe --profile "My App""#,
            r#"D:\Программы, Team\Update.exe --flag=D:/foo/x.exe"#,
            r#"D:\Программы, Team\Update.exe /switch"#,
            r#"D:\Программы, Team\Update.exe "D:\My App\Discord.exe""#,
            r#"D:\Программы, Team\Update.exe "My App\Discord.exe""#,
        ] {
            assert_eq!(validate_app_identity(command).unwrap(), updater);
            assert_eq!(normalize_process_match(command).as_deref(), Some(updater));
            let plan = build_policy_plan(
                &[
                    entry(command, "VPN"),
                    entry("D:/Other/Update.exe", "DIRECT"),
                ],
                &[],
            )
            .unwrap();
            assert!(plan.process_matches.contains(&updater.to_string()));
            assert!(plan
                .process_matches
                .iter()
                .all(|candidate| candidate.replace('\\', "/").eq_ignore_ascii_case(updater)));
        }
        let name = entry("Update.exe", "VPN");
        assert!(build_policy_plan(&[name, entry(updater, "DIRECT")], &[]).is_err());
    }

    #[test]
    fn repeated_identity_parsing_never_selects_an_executable_looking_directory() {
        for image in [
            "D:/Tools.exe Team/Discord.exe",
            "D:/Tools.exe - Service/Discord.exe",
        ] {
            for command in [image.to_owned(), format!(r#""{image}" --profile "My App""#)] {
                let identity = validate_app_identity(&command).unwrap();
                assert_eq!(identity, image);
                assert_eq!(validate_app_identity(&identity).unwrap(), image);
                assert_eq!(normalize_process_match(&command).as_deref(), Some(image));
                let plan = build_policy_plan(&[entry(&identity, "VPN")], &[]).unwrap();
                assert!(plan.process_matches.contains(&identity));
                assert!(plan
                    .process_matches
                    .iter()
                    .all(|candidate| candidate.replace('\\', "/").eq_ignore_ascii_case(image)));
            }
        }
        assert!(validate_app_identity("D:/Tools.exe Team/updater.node").is_err());
    }

    #[test]
    fn ambiguous_executable_boundaries_and_oversized_input_never_reach_core() {
        let limit = format!("D:/{}x/Discord.exe", "a.exe ".repeat(168));
        assert_eq!(limit.len(), 1024);
        assert_eq!(validate_app_identity(&limit).unwrap(), limit);
        assert_eq!(normalize_process_match(&limit).as_ref(), Some(&limit));
        for invalid in [
            "D:/Tools.exe /sub/Discord.exe",
            r"D:\Tools.exe \sub\Discord.exe",
            r#""D:/Tools.exe /sub/Discord.exe" --flag"#,
            r#""D:/Tools.exe --profile Other/Discord.exe""#,
            &limit.replacen("D:/", "D:/x", 1),
        ] {
            assert!(validate_app_identity(invalid).is_err());
            assert!(normalize_process_match(invalid).is_none());
            assert!(process_match_candidates(invalid).is_empty());
        }
    }

    #[test]
    fn full_paths_do_not_expand_to_same_name_executables() {
        let plan = build_policy_plan(
            &[
                entry("C:/A/app.exe", "VPN"),
                entry("D:/B/app.exe", "DIRECT"),
            ],
            &[],
        )
        .unwrap();
        assert!(plan
            .process_matches
            .iter()
            .all(|p| p.contains('/') || p.contains('\\')));
        assert!(plan
            .direct_process_matches
            .iter()
            .all(|p| p.contains('/') || p.contains('\\')));
        assert!(build_policy_plan(
            &[entry("C:/A/app.exe", "VPN"), entry("app.exe", "DIRECT")],
            &[]
        )
        .is_err());
        assert!(build_policy_plan(&[entry("app.exe", "BLOCK")], &[]).is_err());
    }
    #[test]
    fn service_shared_pid_type_exe_and_svchost_are_refused() {
        let services = classify_services(vec![
            service("A", "C:/Svc/a.exe", 1, "Own Process"),
            service("B", "C:/Svc/b.exe", 2, "Share Process"),
            service("C", "C:/Svc/c.exe", 3, "Own Process"),
            service("D", "C:/Svc/d.exe", 3, "Own Process"),
            service("E", "C:/Svc/shared.exe", 4, "Own Process"),
            service("F", "C:/Svc/shared.exe", 5, "Own Process"),
            service("G", "C:/Windows/svchost.exe", 6, "Own Process"),
        ]);
        assert!(services[0].supported);
        assert!(services[1..].iter().all(|s| !s.supported));
        let mut selected = entry("B", "VPN");
        selected.kind = "service".into();
        assert!(build_policy_plan(&[selected.clone()], &services)
            .unwrap_err()
            .starts_with("SERVICE_SHARED"));
        selected.value = "A".into();
        let plan = build_policy_plan(&[selected], &services).unwrap();
        assert_eq!(plan.resolved_services, 1);
    }
    #[test]
    fn rule_bounds_unknown_target_and_disabled_entries() {
        let disabled = SplitTunnelEntryPayload {
            enabled: false,
            ..entry("../evil.exe", "VPN")
        };
        assert!(build_policy_plan(&[disabled], &[])
            .unwrap()
            .process_matches
            .is_empty());
        let mut bad = entry("app.exe", "VPN");
        bad.kind = "folder".into();
        assert!(build_policy_plan(&[bad], &[]).is_err());
        assert!(build_policy_plan(&vec![entry("app.exe", "VPN"); 257], &[]).is_err());
        assert!(build_policy_plan(&[entry("C:/A/../app.exe", "VPN")], &[]).is_err());
    }
    fn fixture_entries(name: &str) -> Vec<SplitTunnelEntryPayload> {
        let text = match name {
            "old" => include_str!("../../tests/fixtures/policies/overwritten-072.json"),
            _ => include_str!("../../tests/fixtures/policies/normalized-upgrade.json"),
        };
        serde_json::from_value(
            serde_json::from_str::<Value>(text).unwrap()["splitTunnelEntries"].clone(),
        )
        .unwrap()
    }
    #[test]
    fn persisted_upgrade_full_frontend_wire_to_native_plan() {
        let old = fixture_entries("old");
        let failure = build_policy_plan(&old, &[]).unwrap_err();
        assert!(failure.starts_with("RULE_INVALID: expected exe name or absolute Windows exe path"));
        assert!(failure.contains("rule #3"));
        let migrated = fixture_entries("new");
        let plan = build_split_tunnel_rule_plan_for_mode(&migrated, "selected").unwrap();
        assert_eq!(plan.resolved_apps, 3);
        assert!(plan.process_matches.contains(&"Discord".into()));
        assert!(plan.process_matches.contains(&"backgroundTaskHost".into()));
        assert!(!plan.default_vpn);
        assert_eq!(migrated.len(), 5); // Quarantined intent is retained, disabled.
    }
    #[test]
    fn valid_windows_identity_matrix_keeps_paths_exact() {
        for value in [
            "chrome.exe",
            "telegram.exe",
            "C:/Program Files/App/App.exe",
            "C:/Program Files (x86)/App/App.exe",
            "C:/Пользователи/Юзер/Программа/App.EXE",
            "multi.part.name.exe",
            "C:/folder.exe/app.exe",
        ] {
            assert_eq!(validate_app_identity(value).unwrap(), value);
            let plan = build_policy_plan(&[entry(value, "VPN")], &[]).unwrap();
            if value.contains('/') {
                assert!(plan
                    .process_matches
                    .iter()
                    .all(|p| p.contains('/') || p.contains('\\')));
            }
        }
        assert_eq!(
            validate_app_identity(r#" "C:\Program Files\A\app.exe" --flag "#).unwrap(),
            "C:/Program Files/A/app.exe"
        );
        let long = format!("C:/{}/app.exe", "long".repeat(100));
        assert!(validate_app_identity(&long).is_ok());
    }
    #[test]
    fn invalid_active_identity_matrix_is_strict_and_diagnostics_hide_parent_path() {
        for value in [
            "",
            "   ",
            "C:/Program Files/App/",
            "C:/not-an-executable.txt",
            "relative/path.exe",
            "1:/app.exe",
            "C::/app.exe",
            "a?.exe",
            "https://example.test/app.exe",
            "Service Display Name",
            "[object Object]",
            "null",
            "undefined",
            "\"C:/unclosed.exe",
            "C:/A/../app.exe",
            "C:/bad//app.exe",
            "app.exe\nargs",
        ] {
            assert!(
                build_policy_plan(&[entry(value, "VPN")], &[]).is_err(),
                "{value}"
            );
        }
        let error = build_policy_plan(&[entry("C:/Users/PrivateUser/invalid.txt", "DIRECT")], &[])
            .unwrap_err();
        assert!(error.contains("application") && error.contains("invalid.txt"));
        assert!(!error.contains("PrivateUser"));
    }
    #[test]
    fn all_selected_exclude_active_and_inactive_policy_matrix() {
        let entries = [
            entry("<invalid stored policy>", "VPN"),
            entry("chrome.exe", "DIRECT"),
        ];
        for mode in ["all", "exclude"] {
            let plan = build_split_tunnel_rule_plan_for_mode(&entries, mode).unwrap();
            assert!(plan.default_vpn && plan.process_matches.is_empty());
            assert!(!plan.direct_process_matches.is_empty());
        }
        assert!(build_split_tunnel_rule_plan_for_mode(&entries, "selected").is_err());
        for mode in ["all", "exclude"] {
            let plan = build_split_tunnel_rule_plan_for_mode(&[], mode).unwrap();
            assert!(plan.default_vpn);
        }
        assert!(build_split_tunnel_rule_plan_for_mode(&[], "selected")
            .unwrap_err()
            .starts_with("RULE_SELECTION_EMPTY"));
        assert!(build_split_tunnel_rule_plan_for_mode(&[], "unknown").is_err());
        assert!(
            build_split_tunnel_rule_plan_for_mode(&[entry("../bad.exe", "DIRECT")], "all").is_err()
        );
        let stale_service = SplitTunnelEntryPayload {
            kind: "service".into(),
            ..entry("RemovedService", "VPN")
        };
        assert!(build_split_tunnel_rule_plan_for_mode(&[stale_service], "all").is_ok());
    }
    #[test]
    fn removed_exe_and_duplicates_are_pure_identity_not_filesystem_checks() {
        let plan = build_policy_plan(
            &[
                entry("C:/Removed/App.exe", "VPN"),
                entry("C:/Removed/App.exe", "VPN"),
                entry("D:/Other/App.exe", "DIRECT"),
            ],
            &[],
        )
        .unwrap();
        assert_eq!(plan.resolved_apps, 2);
        assert!(!plan.process_matches.contains(&"App".into()));
        assert!(build_policy_plan(
            &[
                entry("App.exe", "DIRECT"),
                entry("C:/Removed/App.exe", "VPN")
            ],
            &[]
        )
        .is_err());
    }
    #[test]
    fn current_mode_xray_policy_plan_is_generated_before_any_network_mutation() {
        let template:RuntimeTemplate=serde_json::from_value(json!({"family":"xray","protocol":"vless","outbound":{"protocol":"vless","settings":{"vnext":[{"address":"example.test","port":443,"users":[{"id":"00000000-0000-4000-8000-000000000001"}]}]}}})).unwrap();
        for mode in ["all", "exclude", "selected"] {
            let plan = build_split_tunnel_rule_plan_for_mode(
                &[entry("chrome.exe", "DIRECT"), entry("telegram.exe", "VPN")],
                mode,
            )
            .unwrap();
            let (config, _, _) = build_xray_config_with_plan(
                &template,
                "tun",
                "ipv4",
                Some("192.0.2.1"),
                Some(plan),
                None,
                None,
            )
            .unwrap();
            let rules = config["routing"]["rules"].as_array().unwrap();
            assert!(rules
                .iter()
                .any(|r| r["ruleTag"] == "tun-explicit-direct-processes"));
            let fallback = rules
                .iter()
                .find(|r| {
                    r["ruleTag"]
                        == if mode == "selected" {
                            "tun-unselected-direct"
                        } else {
                            "tun-all-vpn"
                        }
                })
                .unwrap();
            assert_eq!(
                fallback["outboundTag"],
                if mode == "selected" {
                    "direct"
                } else {
                    "proxy"
                }
            );
            assert_eq!(
                rules
                    .iter()
                    .any(|r| r["ruleTag"] == "tun-selected-processes"),
                mode == "selected"
            );
        }
    }
    #[cfg(target_os = "windows")]
    #[test]
    fn real_service_inventory_is_read_only() {
        let services = service_inventory().unwrap();
        assert!(!services.is_empty());
        assert!(services.len() <= 2048);
    }
}
