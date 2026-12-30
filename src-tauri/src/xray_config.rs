use super::*;

// Host addresses on the disposable adapter, not LAN prefixes or next hops.
pub(crate) const TUN_GATEWAY_IPV4: &str = "172.19.0.1/32";
pub(crate) const TUN_GATEWAY_IPV6: &str = "fdfe:dcba:9876::1/128";
pub(crate) const TUN_MTU: u32 = 1400;
pub(crate) const TUN_DNS: [&str; 2] = ["1.1.1.1", "8.8.8.8"];

#[derive(Clone, Copy)]
pub(crate) struct TunInterfacePlan {
    pub(crate) ipv6_guard: bool,
    pub(crate) adapter_dns: bool,
}

impl TunInterfacePlan {
    pub(crate) fn gateways(self) -> &'static [&'static str] {
        if self.ipv6_guard {
            &[TUN_GATEWAY_IPV4, TUN_GATEWAY_IPV6]
        } else {
            &[TUN_GATEWAY_IPV4]
        }
    }

    pub(crate) fn dns(self) -> &'static [&'static str] {
        if self.adapter_dns {
            &TUN_DNS
        } else {
            &[]
        }
    }
}

pub(crate) fn tune_outbound_for_performance(outbound: &mut Value) {
    let Some(outbound_map) = outbound.as_object_mut() else {
        return;
    };

    let protocol = outbound_map
        .get("protocol")
        .and_then(Value::as_str)
        .unwrap_or_default();

    // Hysteria/Hysteria2 is QUIC/UDP based. TCP socket options do not help it and can make
    // generated configs invalid/noisier, so keep it untouched.
    if protocol.eq_ignore_ascii_case("hysteria") || protocol.eq_ignore_ascii_case("hysteria2") {
        return;
    }

    let stream_settings = outbound_map
        .entry("streamSettings".to_string())
        .or_insert_with(|| json!({}));

    let Some(stream_map) = stream_settings.as_object_mut() else {
        return;
    };

    let network = stream_map
        .get("network")
        .and_then(Value::as_str)
        .unwrap_or("raw")
        .to_string();

    let sockopt = stream_map
        .entry("sockopt".to_string())
        .or_insert_with(|| json!({}));

    if let Some(sockopt_map) = sockopt.as_object_mut() {
        // Keep-alive helps detect dead TCP sessions faster and avoids hanging
        // reconnects. Do not force TCP Fast Open: on some Windows/network-driver
        // combinations it can make reconnects less predictable.
        sockopt_map
            .entry("tcpKeepAliveInterval".to_string())
            .or_insert_with(|| json!(30));
    }

    // XHTTP/HTTPUpgrade/WS/GRPC already multiplex at their transport layer or
    // are sensitive to mux. Do not force Xray mux globally: it can hurt speed
    // on modern Reality/XHTTP nodes.
    if matches!(network.as_str(), "xhttp" | "grpc" | "ws" | "httpupgrade") {
        outbound_map.remove("mux");
    }
}

const ROUTING_EXCLUSION_LIMIT: usize = 300;

fn is_valid_domain_label(label: &str) -> bool {
    if label.is_empty() || label.len() > 63 {
        return false;
    }

    let bytes = label.as_bytes();
    if bytes.first() == Some(&b'-') || bytes.last() == Some(&b'-') {
        return false;
    }

    bytes
        .iter()
        .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
}

fn normalize_route_domain(raw_value: &str) -> Option<String> {
    let mut value = raw_value.trim().to_ascii_lowercase();
    if value.is_empty() || value.len() > 253 {
        return None;
    }

    for prefix in ["https://", "http://", "socks5://", "socks4://"] {
        if value.starts_with(prefix) {
            value = value.trim_start_matches(prefix).to_string();
            break;
        }
    }

    value = value
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default()
        .trim()
        .trim_end_matches('.')
        .to_string();

    if let Some(stripped) = value.strip_prefix("*.") {
        value = format!(".{stripped}");
    }

    if let Some((host, port)) = value.rsplit_once(':') {
        if !host.contains(':') && port.chars().all(|ch| ch.is_ascii_digit()) {
            value = host.to_string();
        }
    }

    let domain = value.strip_prefix('.').unwrap_or(&value);
    if domain.is_empty() || domain.contains("..") || domain.contains('_') {
        return None;
    }

    if !domain.split('.').all(is_valid_domain_label) {
        return None;
    }

    Some(value)
}

fn normalize_route_ip(raw_value: &str) -> Option<String> {
    let value = raw_value.trim();
    if value.is_empty() {
        return None;
    }

    if let Some((ip, prefix)) = value.split_once('/') {
        let parsed_ip = ip.trim().parse::<Ipv4Addr>().ok()?;
        let parsed_prefix = prefix.trim().parse::<u8>().ok()?;
        if parsed_prefix > 32 {
            return None;
        }
        return Some(format!("{parsed_ip}/{parsed_prefix}"));
    }

    value
        .trim()
        .parse::<Ipv4Addr>()
        .ok()
        .map(|ip| ip.to_string())
}

fn tld_domain_matcher(tld: &str) -> String {
    format!("regexp:(^|\\.){tld}$")
}

fn custom_domain_matcher(domain: &str) -> String {
    if let Some(suffix) = domain.strip_prefix('.') {
        return tld_domain_matcher(&suffix.replace('.', "\\."));
    }

    format!("domain:{domain}")
}

pub(crate) fn build_routing_exclusion_rule_plan(
    exclusions: Option<&RoutingExclusionSettingsPayload>,
) -> RoutingExclusionRulePlan {
    let mut plan = RoutingExclusionRulePlan {
        domain_rules: Vec::new(),
        ip_rules: Vec::new(),
        skipped_notes: Vec::new(),
    };

    let Some(exclusions) = exclusions else {
        return plan;
    };

    if !exclusions.enabled {
        return plan;
    }

    if exclusions.bypass_ru_domains {
        plan.domain_rules.push(tld_domain_matcher("ru"));
    }
    if exclusions.bypass_su_domains {
        plan.domain_rules.push(tld_domain_matcher("su"));
    }
    if exclusions.bypass_rf_domains {
        plan.domain_rules.push(tld_domain_matcher("xn--p1ai"));
    }

    for raw_domain in &exclusions.domains {
        if plan.domain_rules.len() >= ROUTING_EXCLUSION_LIMIT {
            plan.skipped_notes.push(
                "Routing exclusions: часть доменов пропущена из-за лимита direct-правил."
                    .to_string(),
            );
            break;
        }

        match normalize_route_domain(raw_domain) {
            Some(domain) => {
                let matcher = custom_domain_matcher(&domain);
                if !plan.domain_rules.iter().any(|item| item == &matcher) {
                    plan.domain_rules.push(matcher);
                }
            }
            None => plan.skipped_notes.push(format!(
                "Routing exclusions: домен пропущен как некорректный: {raw_domain}"
            )),
        }
    }

    for raw_ip in &exclusions.ips {
        if plan.ip_rules.len() >= ROUTING_EXCLUSION_LIMIT {
            plan.skipped_notes.push(
                "Routing exclusions: часть IPv4/CIDR пропущена из-за лимита direct-правил."
                    .to_string(),
            );
            break;
        }

        match normalize_route_ip(raw_ip) {
            Some(ip) => {
                if !plan.ip_rules.iter().any(|item| item == &ip) {
                    plan.ip_rules.push(ip);
                }
            }
            None => plan.skipped_notes.push(format!(
                "Routing exclusions: IPv4/CIDR пропущен как некорректный: {raw_ip}"
            )),
        }
    }

    plan
}

fn routing_exclusion_inbound_tags(network_mode: &str) -> Vec<&'static str> {
    let mut tags = vec!["socks-in", "http-in"];
    if network_mode == "tun" {
        tags.push("tun-in");
    }
    tags
}

fn value_string_field(value: &Value, key: &str) -> Option<String> {
    value
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(ToString::to_string)
}

fn outbound_tag(value: &Value) -> Option<String> {
    value_string_field(value, "tag")
}

fn is_supported_proxy_protocol(protocol: &str) -> bool {
    matches!(
        protocol.to_ascii_lowercase().as_str(),
        "vless" | "vmess" | "trojan" | "shadowsocks" | "hysteria" | "hysteria2"
    )
}

fn apply_send_through_to_proxy_outbounds(outbounds: &mut [Value], send_through_ip: Option<&str>) {
    let Some(ip) = send_through_ip else {
        return;
    };

    for outbound in outbounds {
        let protocol = outbound
            .get("protocol")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if !is_supported_proxy_protocol(protocol) {
            continue;
        }

        if let Some(map) = outbound.as_object_mut() {
            set_client_owned_xray_field(map, "sendThrough", Value::String(ip.to_string()));
        }
    }
}

// Provider tags must never collide with client adapters or accidentally select
// an injected loopback/direct outbound in a provider balancer.
fn adapter_namespace(config: &Value) -> String {
    let mut prefixes = Vec::new();
    for section in ["outbounds", "inbounds"] {
        if let Some(items) = config.get(section).and_then(Value::as_array) {
            prefixes.extend(
                items
                    .iter()
                    .filter_map(|item| item.get("tag").and_then(Value::as_str))
                    .filter(|tag| !tag.is_empty()),
            );
        }
    }
    if let Some(items) = config
        .pointer("/routing/balancers")
        .and_then(Value::as_array)
    {
        for item in items {
            if let Some(selectors) = item.get("selector").and_then(Value::as_array) {
                prefixes.extend(
                    selectors
                        .iter()
                        .filter_map(Value::as_str)
                        .filter(|tag| !tag.is_empty()),
                );
            }
        }
    }
    for index in 0..=prefixes.len() {
        let prefix = if index == 0 {
            "__vkarmani.".into()
        } else {
            format!(
                "{}vkarmani.",
                char::from_u32(0xe000 + index as u32).unwrap_or('\u{f8ff}')
            )
        };
        if !prefixes
            .iter()
            .any(|tag| prefix.starts_with(tag) || tag.starts_with(&prefix))
        {
            return prefix;
        }
    }
    unreachable!("finite tag set cannot cover all allocated namespace prefixes")
}

fn merge_stats_policy(config: &mut Value) {
    if !config["policy"].is_object() {
        config["policy"] = json!({});
    }
    if !config["policy"]["levels"].is_object() {
        config["policy"]["levels"] = json!({});
    }
    if !config["policy"]["levels"]["0"].is_object() {
        config["policy"]["levels"]["0"] = json!({});
    }
    if !config["policy"]["system"].is_object() {
        config["policy"]["system"] = json!({});
    }
    for (path, flags) in [
        (
            "/policy/levels/0",
            &["statsUserUplink", "statsUserDownlink"][..],
        ),
        (
            "/policy/system",
            &[
                "statsInboundUplink",
                "statsInboundDownlink",
                "statsOutboundUplink",
                "statsOutboundDownlink",
            ][..],
        ),
    ] {
        let map = config
            .pointer_mut(path)
            .and_then(Value::as_object_mut)
            .expect("policy object created");
        for flag in flags {
            if matches!(*flag, "statsInboundUplink" | "statsInboundDownlink") {
                // The runtime replaces provider inbounds with its own listeners.
                set_client_owned_xray_field(map, flag, json!(true));
            } else {
                map.entry((*flag).to_string()).or_insert(json!(true));
            }
        }
    }
    if config.get("stats").map_or(true, Value::is_null) {
        config["stats"] = json!({});
    }
}

// Go encoding/json matches ASCII field names case-insensitively, including
// Unicode simple-fold equivalents long-s and Kelvin sign. Rust JSON map lookup
// is exact. Remove every equivalent spelling at client-owned boundaries before
// serialization so a later alias cannot override the sanitized canonical key.
fn xray_json_field_matches(name: &str, field: &str) -> bool {
    name.chars()
        .map(|character| match character {
            '\u{017f}' => 's',
            '\u{212a}' => 'k',
            other => other.to_ascii_lowercase(),
        })
        .eq(field
            .chars()
            .map(|character| character.to_ascii_lowercase()))
}

fn set_client_owned_xray_field(map: &mut serde_json::Map<String, Value>, key: &str, value: Value) {
    map.retain(|name, _| !xray_json_field_matches(name, key));
    map.insert(key.into(), value);
}

struct FullConfigAdapterSettings<'a> {
    log_object: Value,
    domain_strategy: &'a str,
    dns_query_strategy: &'a str,
    send_through_ip: Option<&'a str>,
}

fn build_from_full_xray_config_template(
    template: &RuntimeTemplate,
    full_config: &Value,
    mut inbounds: Vec<Value>,
    mut adapter_rules: Vec<Value>,
    mut direct_outbound: Value,
    mut block_outbound: Value,
    settings: FullConfigAdapterSettings<'_>,
) -> Option<Value> {
    let FullConfigAdapterSettings {
        log_object,
        domain_strategy,
        dns_query_strategy,
        send_through_ip,
    } = settings;
    let mut config = full_config.clone();
    config.as_object()?;
    // Optional Xray sections may be JSON null; materialize only sections that
    // the client adapter must augment, keeping the canonical input untouched.
    for section in ["log", "api"] {
        if config.get(section).is_some_and(Value::is_null) {
            config[section] = json!({});
        }
    }
    let namespace = adapter_namespace(&config);
    let own = |tag: &str| format!("{namespace}{tag}");
    let api_tag = config
        .pointer("/api/tag")
        .and_then(Value::as_str)
        .filter(|tag| !tag.is_empty())
        .map(ToString::to_string)
        .unwrap_or_else(|| own("api"));
    let mut outbounds = config.get("outbounds")?.as_array()?.clone();
    // Independent nodes can be untagged. Match the exact imported outbound
    // before physical binding changes it, without rewriting another node's tag.
    let target = if template.profile_kind.as_deref() == Some("node") {
        outbounds
            .iter_mut()
            .find(|item| **item == template.outbound)?
    } else {
        outbounds.first_mut()?
    };
    let default_tag = outbound_tag(target).unwrap_or_else(|| {
        let tag = own("default");
        target["tag"] = json!(tag);
        tag
    });
    // Imported transport/mux/policy settings are not performance-tuned away.
    // TUN alone binds sockets to the observed physical address to prevent loops.
    apply_send_through_to_proxy_outbounds(&mut outbounds, send_through_ip);
    if let Some(ip) = send_through_ip {
        for outbound in &mut outbounds {
            if outbound.get("protocol").and_then(Value::as_str) == Some("freedom") {
                set_client_owned_xray_field(outbound.as_object_mut()?, "sendThrough", json!(ip));
            }
        }
    }
    direct_outbound["tag"] = json!(own("direct"));
    block_outbound["tag"] = json!(own("block"));
    let provider_tags: Vec<String> = outbounds.iter().filter_map(outbound_tag).collect();
    // An empty selector means every ORIGINAL outbound, not the new adapters.
    if let Some(balancers) = config
        .pointer_mut("/routing/balancers")
        .and_then(Value::as_array_mut)
    {
        for balancer in balancers {
            if balancer
                .get("selector")
                .and_then(Value::as_array)
                .is_some_and(|values| values.iter().any(|value| value.as_str() == Some("")))
            {
                balancer["selector"] = json!(provider_tags);
            }
        }
    }
    for inbound in &mut inbounds {
        if let Some(tag) = inbound
            .get("tag")
            .and_then(Value::as_str)
            .map(ToString::to_string)
        {
            inbound["tag"] = json!(own(&tag));
        }
    }
    let mut strategies = config
        .as_object()?
        .iter()
        .filter(|(section, _)| xray_json_field_matches(section, "routing"))
        .filter_map(|(_, value)| value.as_object())
        .flat_map(|routing| routing.iter())
        .filter(|(key, _)| xray_json_field_matches(key, "domainStrategy"))
        .peekable();
    let has_domain_strategy = strategies.peek().is_some();
    // With IPOnDemand the first IP matcher can resolve a sniffed Host/SNI
    // instead of checking the packet destination. Xray loopback preserves
    // RouteTarget and the source, but skips DNS in the nested routing pass.
    // Scope that pass to TUN and leave provider and user domain rules intact.
    let packet_policy = inbounds.iter().any(|item| item["protocol"] == "tun")
        && strategies.any(|(_, value)| {
            value
                .as_str()
                .is_some_and(|s| s.eq_ignore_ascii_case("IPOnDemand"))
        });
    for rule in &mut adapter_rules {
        if let Some(tags) = rule.get_mut("inboundTag").and_then(Value::as_array_mut) {
            for tag in tags {
                if let Some(original) = tag.as_str() {
                    *tag = json!(own(if packet_policy && original == "tun-in" {
                        "policy-tun"
                    } else {
                        original
                    }));
                }
            }
        }
        if let Some(tag) = rule
            .get("outboundTag")
            .and_then(Value::as_str)
            .map(ToString::to_string)
        {
            rule["outboundTag"] = json!(if tag == "api" {
                api_tag.clone()
            } else if tag == "proxy" {
                own("dispatch-tun")
            } else {
                own(&tag)
            });
        }
    }
    if packet_policy {
        adapter_rules.insert(
            0,
            json!({
                "type": "field", "inboundTag": [own("tun-in")],
                "outboundTag": own("packet-policy"), "ruleTag": own("enter-policy")
            }),
        );
        outbounds.push(json!({
            "tag": own("packet-policy"), "protocol": "loopback",
            "settings": { "inboundTag": own("policy-tun") }
        }));
    }
    let virtual_tags = [
        own("profile-socks"),
        own("profile-http"),
        own("profile-tun"),
    ];
    let provider_rules = config
        .pointer("/routing/rules")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let needs_protocol = provider_rules.iter().any(|rule| {
        rule.as_object().is_some_and(|rule| {
            rule.iter().any(|(key, value)| {
                xray_json_field_matches(key, "protocol")
                    && value
                        .as_array()
                        .is_some_and(|protocols| !protocols.is_empty())
            })
        })
    });
    for (source, target) in [
        ("socks-in", "socks"),
        ("http-in", "http"),
        ("tun-in", "tun"),
    ] {
        let mut settings = json!({"inboundTag": own(&format!("profile-{target}"))});
        // Xray loopback starts a fresh session.Content, including Protocol.
        // Repeat route-only sniffing when a provider rule needs that protocol.
        if needs_protocol {
            let tag = own(source);
            if let Some(sniffing) = inbounds
                .iter()
                .find(|inbound| inbound["tag"] == tag)
                .and_then(|inbound| inbound.get("sniffing"))
            {
                settings["sniffing"] = sniffing.clone();
            }
        }
        outbounds.push(json!({"tag":own(&format!("dispatch-{target}")),"protocol":"loopback","settings":settings}));
        if source != "tun-in" {
            adapter_rules.push(json!({"type":"field","inboundTag":[own(source)],"outboundTag":own(&format!("dispatch-{target}")),"ruleTag":own(&format!("enter-{target}"))}));
        }
    }
    for mut rule in provider_rules {
        let scope = if let Some(tags) = rule.get("inboundTag").and_then(Value::as_array) {
            let mut mapped = Vec::new();
            for tag in tags {
                let declaration = full_config
                    .get("inbounds")
                    .and_then(Value::as_array)
                    .and_then(|items| items.iter().find(|item| item.get("tag") == Some(tag)));
                match declaration
                    .and_then(|item| item.get("protocol"))
                    .and_then(Value::as_str)
                {
                    Some("socks") => {
                        mapped.extend([json!(own("profile-socks")), json!(own("profile-tun"))])
                    }
                    Some("http") => {
                        mapped.extend([json!(own("profile-http")), json!(own("profile-tun"))])
                    }
                    _ => mapped.push(tag.clone()), // Preserve unknown selectors; never widen them.
                }
            }
            mapped
        } else {
            virtual_tags.iter().map(|tag| json!(tag)).collect()
        };
        set_client_owned_xray_field(rule.as_object_mut()?, "inboundTag", json!(scope));
        adapter_rules.push(rule);
    }
    adapter_rules.push(json!({"type":"field","inboundTag":virtual_tags,"outboundTag":default_tag,"ruleTag":own("provider-default")}));
    outbounds.extend([direct_outbound, block_outbound]);
    let map = config.as_object_mut()?;
    set_client_owned_xray_field(map, "inbounds", json!(inbounds));
    set_client_owned_xray_field(map, "outbounds", json!(outbounds));
    let routing = map.entry("routing").or_insert(json!({})).as_object_mut()?;
    if !has_domain_strategy {
        routing.insert("domainStrategy".into(), json!(domain_strategy));
    }
    set_client_owned_xray_field(routing, "rules", json!(adapter_rules));
    // Client-owned listeners and log sinks are explicit runtime adapter boundaries.
    let log = map.entry("log").or_insert(json!({})).as_object_mut()?;
    for (key, value) in log_object.as_object()? {
        set_client_owned_xray_field(log, key, value.clone());
    }
    set_client_owned_xray_field(log, "access", json!("none"));
    if !map.keys().any(|key| xray_json_field_matches(key, "dns")) {
        map.insert(
            "dns".into(),
            json!({"queryStrategy":dns_query_strategy,"servers":["1.1.1.1","8.8.8.8","localhost"]}),
        );
    }
    let api = map.entry("api").or_insert(json!({})).as_object_mut()?;
    set_client_owned_xray_field(api, "tag", json!(api_tag));
    api.retain(|name, _| !xray_json_field_matches(name, "listen"));
    if api.iter().any(|(name, value)| {
        xray_json_field_matches(name, "services")
            && !value.is_null()
            && !value
                .as_array()
                .is_some_and(|services| services.iter().all(Value::is_string))
    }) {
        return None;
    }
    // Provider API handlers are not capabilities of this client-owned listener.
    // StatsService is the only consumer used by VKarmani.
    set_client_owned_xray_field(api, "services", json!(["StatsService"]));
    merge_stats_policy(&mut config);
    Some(config)
}

// Older Xray translated transportLayer=true to this exact dialer setting.
// The protocol-layer path is equivalent only for an unmodified RAW socket.
fn migrate_legacy_outbound_dialers(config: &mut Value) -> Result<(), String> {
    let Some(outbounds) = config.get_mut("outbounds").and_then(Value::as_array_mut) else {
        return Ok(());
    };
    for (index, outbound) in outbounds.iter_mut().enumerate() {
        let Some(outbound) = outbound.as_object_mut() else {
            continue;
        };
        let error = |reason| format!("XRAY_COMPAT: outbounds[{index}].proxySettings: {reason}");
        let aliases = |map: &serde_json::Map<String, Value>, field: &str| {
            map.keys()
                .any(|key| key != field && xray_json_field_matches(key, field))
        };
        if aliases(outbound, "proxySettings") {
            return Err(error("use canonical field names for a legacy chain"));
        }
        let Some(legacy) = outbound.get("proxySettings").filter(|v| !v.is_null()) else {
            continue;
        };
        let legacy = legacy
            .as_object()
            .ok_or_else(|| error("expected an object"))?;
        if legacy
            .keys()
            .any(|key| !matches!(key.as_str(), "tag" | "transportLayer"))
        {
            return Err(error("unknown legacy chain option"));
        }
        let tag = legacy
            .get("tag")
            .and_then(Value::as_str)
            .filter(|tag| !tag.trim().is_empty())
            .ok_or_else(|| error("missing dialer target"))?
            .to_owned();
        let transport_layer = match legacy.get("transportLayer") {
            None => false,
            Some(value) => value
                .as_bool()
                .ok_or_else(|| error("expected boolean transportLayer"))?,
        };
        if aliases(outbound, "streamSettings") {
            return Err(error("ambiguous streamSettings"));
        }
        let stream = outbound
            .entry("streamSettings")
            .or_insert_with(|| json!({}))
            .as_object_mut()
            .ok_or_else(|| error("invalid streamSettings"))?;
        if aliases(stream, "sockopt") {
            return Err(error("ambiguous sockopt"));
        }
        if !transport_layer
            && !stream.iter().all(|(key, value)| match key.as_str() {
                "network" => matches!(value.as_str(), Some("" | "raw" | "tcp")),
                "security" => matches!(value.as_str(), Some("" | "none")),
                _ => false,
            })
        {
            return Err(error(
                "legacy protocol-layer detour cannot preserve this transport",
            ));
        }
        let socket = stream
            .entry("sockopt")
            .or_insert_with(|| json!({}))
            .as_object_mut()
            .ok_or_else(|| error("invalid sockopt"))?;
        if socket.contains_key("dialerProxy") || aliases(socket, "dialerProxy") {
            return Err(error("conflicts with sockopt.dialerProxy"));
        }
        socket.insert("dialerProxy".into(), json!(tag));
        outbound.remove("proxySettings");
    }
    Ok(())
}

#[cfg(test)]
pub(crate) fn build_xray_config(
    template: &RuntimeTemplate,
    network_mode: &str,
    ip_stack: &str,
    send_through_ip: Option<&str>,
    split_tunnel_entries: &[SplitTunnelEntryPayload],
    routing_exclusions: Option<&RoutingExclusionSettingsPayload>,
    runtime_log_path: Option<&Path>,
) -> Result<(Value, SplitTunnelRulePlan, RoutingExclusionRulePlan), String> {
    build_xray_config_with_plan(
        template,
        network_mode,
        ip_stack,
        send_through_ip,
        if network_mode == "tun" {
            // Empty policy fixtures represent ordinary all-application TUN.
            Some(build_split_tunnel_rule_plan_for_mode(
                split_tunnel_entries,
                if split_tunnel_entries.is_empty() {
                    "all"
                } else {
                    "selected"
                },
            )?)
        } else {
            None
        },
        routing_exclusions,
        runtime_log_path,
    )
}

// Validate the fields whose malformed values can be silently discarded or
// cause failures inside Xray. Keep the provider graph and every mask unchanged.
fn validate_runtime_transport_fields(config: &Value) -> Result<(), String> {
    type Object = serde_json::Map<String, Value>;

    fn field<'a>(object: &'a Object, name: &str, path: &str) -> Result<Option<&'a Value>, String> {
        let mut values = object
            .iter()
            .filter(|(key, _)| xray_json_field_matches(key, name));
        let value = values.next().map(|(_, value)| value);
        if values.next().is_some() {
            return Err(format!("XRAY_COMPAT: {path}.{name}: duplicate field"));
        }
        Ok(value)
    }

    fn string_range_min(value: &str) -> Option<i32> {
        value.parse::<i32>().ok().or_else(|| {
            let (a, b) = value.split_once('-')?;
            Some(a.parse::<i32>().ok()?.min(b.parse::<i32>().ok()?))
        })
    }

    fn range_min(value: &Value) -> Option<i32> {
        value
            .as_i64()
            .and_then(|n| i32::try_from(n).ok())
            .or_else(|| value.as_str().and_then(string_range_min))
    }

    fn valid_spider_path(path: &str) -> bool {
        let bytes = path.as_bytes();
        // A network-path authority is not a local path. Malformed percent
        // escapes and control characters can make Xray dereference a nil URL.
        path.is_empty()
            || (path.starts_with('/')
                && (!path.starts_with("//") || path.starts_with("///"))
                && !bytes.iter().any(|byte| *byte < 0x20 || *byte == 0x7f)
                && bytes.iter().enumerate().all(|(i, byte)| {
                    *byte != b'%'
                        || bytes
                            .get(i + 1..i + 3)
                            .is_some_and(|hex| hex.iter().all(u8::is_ascii_hexdigit))
                }))
    }

    let Some(outbounds) = config.get("outbounds").and_then(Value::as_array) else {
        return Ok(());
    };
    for (index, outbound) in outbounds.iter().enumerate() {
        let Some(outbound) = outbound.as_object() else {
            continue;
        };
        let root = format!("outbounds[{index}]");
        let Some(stream) = field(outbound, "streamSettings", &root)?.and_then(Value::as_object)
        else {
            continue;
        };
        let stream_path = format!("{root}.streamSettings");
        let is_reality = field(stream, "security", &stream_path)?
            .and_then(Value::as_str)
            .is_some_and(|security| security.eq_ignore_ascii_case("reality"));
        let reality = if is_reality {
            field(stream, "realitySettings", &stream_path)?
        } else {
            None
        };
        if let Some(reality) = reality.and_then(Value::as_object) {
            let path = format!("{stream_path}.realitySettings");
            if field(reality, "spiderX", &path)?
                .is_some_and(|v| !v.as_str().is_some_and(valid_spider_path))
            {
                return Err(format!("XRAY_COMPAT: {path}.spiderX: expected an escaped local path or an empty string"));
            }
        }
        let Some(finalmask) = field(stream, "finalmask", &stream_path)?.and_then(Value::as_object)
        else {
            continue;
        };
        let mask_path = format!("{stream_path}.finalmask");
        let Some(masks) = field(finalmask, "tcp", &mask_path)?.and_then(Value::as_array) else {
            continue;
        };
        for (mask_index, mask) in masks.iter().enumerate() {
            let Some(mask) = mask.as_object() else {
                continue;
            };
            let path = format!("{mask_path}.tcp[{mask_index}]");
            if field(mask, "type", &path)?.and_then(Value::as_str) != Some("fragment") {
                continue;
            }
            let settings = field(mask, "settings", &path)?.and_then(Value::as_object);
            let path = format!("{path}.settings");
            let error =
                |field: &str, reason: &str| format!("XRAY_COMPAT: {path}.{field}: {reason}");
            let settings = settings.ok_or_else(|| error("length", "fragment settings required"))?;
            let packets = field(settings, "packets", &path)?
                .map(|v| {
                    v.as_str()
                        .ok_or_else(|| error("packets", "expected a packet range or tlshello"))
                })
                .transpose()?
                .unwrap_or_default();
            let tls = packets.eq_ignore_ascii_case("tlshello");
            if !tls
                && !packets.is_empty()
                && !matches!(string_range_min(packets), Some(min) if min > 0)
            {
                return Err(error("packets", "expected a positive packet range"));
            }
            for (plural, singular, is_length) in
                [("lengths", "length", true), ("delays", "delay", false)]
            {
                let many = field(settings, plural, &path)?;
                let one = field(settings, singular, &path)?;
                let valid = |value: &Value, last: bool| {
                    // TLS must not emit empty records. Raw mode can skip a
                    // nonterminal fragment, but the repeated tail must progress.
                    let minimum = i32::from(is_length && (tls || last));
                    range_min(value).is_some_and(|min| min >= minimum)
                };
                if let Some(value) = many {
                    if one.is_some() {
                        return Err(error(plural, "conflicts with singular field"));
                    }
                    let values = value
                        .as_array()
                        .filter(|items| !items.is_empty())
                        .ok_or_else(|| error(plural, "expected a nonempty array"))?;
                    if !values
                        .iter()
                        .enumerate()
                        .all(|(i, v)| valid(v, i + 1 == values.len()))
                    {
                        return Err(error(plural, "invalid integer/range bounds"));
                    }
                } else if !one.map_or(!is_length, |v| valid(v, true)) {
                    return Err(error(singular, "invalid or missing integer/range bounds"));
                }
            }
            if field(settings, "maxSplit", &path)?
                .is_some_and(|v| !matches!(range_min(v), Some(min) if min >= 0))
            {
                return Err(error("maxSplit", "expected a nonnegative integer/range"));
            }
        }
    }
    Ok(())
}

pub(crate) fn build_xray_config_with_plan(
    template: &RuntimeTemplate,
    network_mode: &str,
    ip_stack: &str,
    send_through_ip: Option<&str>,
    prepared_policy: Option<SplitTunnelRulePlan>,
    routing_exclusions: Option<&RoutingExclusionSettingsPayload>,
    runtime_log_path: Option<&Path>,
) -> Result<(Value, SplitTunnelRulePlan, RoutingExclusionRulePlan), String> {
    let plan = if network_mode == "tun" {
        prepared_policy.ok_or("POLICY_PLAN_REQUIRED")?
    } else {
        SplitTunnelRulePlan {
            default_vpn: false,
            process_matches: Vec::new(),
            direct_process_matches: Vec::new(),
            resolved_apps: 0,
            resolved_services: 0,
            skipped_notes: Vec::new(),
        }
    };

    let routing_exclusion_plan = build_routing_exclusion_rule_plan(routing_exclusions);

    let mut outbound = if template.outbound.is_object() {
        template.outbound.clone()
    } else {
        json!({})
    };

    tune_outbound_for_performance(&mut outbound);

    if let Some(map) = outbound.as_object_mut() {
        map.insert("tag".to_string(), Value::String("proxy".to_string()));
        if let Some(ip) = send_through_ip {
            // В TUN режиме исходный адрес должен соответствовать текущему физическому
            // адаптеру после остановки старого runtime. Не сохраняем sendThrough из
            // импортированного/старого шаблона, иначе можно получить loop при soft switch.
            set_client_owned_xray_field(map, "sendThrough", Value::String(ip.to_string()));
        }
    }

    let mut inbounds = vec![
        json!({
            "tag": "socks-in",
            "listen": "127.0.0.1",
            "port": SOCKS_PORT,
            "protocol": "socks",
            "settings": {
                "udp": true,
                "auth": "noauth"
            },
            "sniffing": {
                "enabled": true,
                "destOverride": ["http", "tls", "quic"],
                "routeOnly": true
            }
        }),
        json!({
            "tag": "http-in",
            "listen": "127.0.0.1",
            "port": HTTP_PORT,
            "protocol": "http",
            "settings": {},
            "sniffing": {
                "enabled": true,
                "destOverride": ["http", "tls"],
                "routeOnly": true
            }
        }),
        json!({
            "tag": "api-in",
            "listen": "127.0.0.1",
            "port": XRAY_API_PORT,
            "protocol": "dokodemo-door",
            "settings": {
                "address": "127.0.0.1"
            }
        }),
    ];

    let mut routing_rules = vec![json!({
        "inboundTag": ["api-in"],
        "outboundTag": "api",
        "type": "field",
        "ruleTag": "xray-api"
    })];

    let routing_exclusion_inbounds = routing_exclusion_inbound_tags(network_mode);
    if !routing_exclusion_plan.domain_rules.is_empty() {
        routing_rules.push(json!({
            "inboundTag": routing_exclusion_inbounds.clone(),
            "domain": routing_exclusion_plan.domain_rules.clone(),
            "outboundTag": "direct",
            "ruleTag": "user-domain-direct"
        }));
    }
    if !routing_exclusion_plan.ip_rules.is_empty() {
        routing_rules.push(json!({
            "inboundTag": routing_exclusion_inbounds,
            "ip": routing_exclusion_plan.ip_rules.clone(),
            "outboundTag": "direct",
            "ruleTag": "user-ip-direct"
        }));
    }

    if network_mode == "tun" {
        let interface = TunInterfacePlan {
            ipv6_guard: true,
            adapter_dns: plan.default_vpn,
        };
        inbounds.push(json!({
            "tag": "tun-in",
            "protocol": "tun",
            "settings": {
                "name": TUN_INTERFACE_NAME,
                "MTU": TUN_MTU,
                "gateway": interface.gateways(),
                "dns": interface.dns(),
                "autoSystemRoutingTable": [],
                "userLevel": 0
            },
            "sniffing": {
                "enabled": true,
                "destOverride": ["http", "tls", "quic"],
                "routeOnly": true
            }
        }));

        routing_rules.push(json!({
            "inboundTag": ["tun-in"],
            "process": ["self/", "xray/"],
            "outboundTag": "direct",
            "ruleTag": "tun-core-self-direct"
        }));

        routing_rules.push(json!({
            "inboundTag": ["tun-in"],
            "ip": private_bypass_cidrs(),
            "outboundTag": "direct",
            "ruleTag": "tun-private-direct"
        }));

        if !plan.direct_process_matches.is_empty() {
            routing_rules.push(json!({"inboundTag":["tun-in"],"process":plan.direct_process_matches,"outboundTag":"direct","ruleTag":"tun-explicit-direct-processes"}));
        }

        if !plan.process_matches.is_empty() {
            routing_rules.push(json!({
                "inboundTag": ["tun-in"],
                "process": plan.process_matches.clone(),
                "outboundTag": "proxy",
                "ruleTag": "tun-selected-processes"
            }));
        }
        if ip_stack == "ipv4" && !plan.process_matches.is_empty() {
            let selected_index = routing_rules
                .iter()
                .position(|r| r["ruleTag"] == "tun-selected-processes")
                .expect("selected rule");
            routing_rules.insert(selected_index, json!({"inboundTag":["tun-in"],"process":plan.process_matches.clone(),"ip":["::/0"],"outboundTag":"block","ruleTag":"tun-selected-ipv6-guard"}));
        }
        if plan.default_vpn && ip_stack == "ipv4" {
            routing_rules.push(json!({"inboundTag":["tun-in"],"ip":["::/0"],"outboundTag":"block","ruleTag":"tun-default-ipv6-guard"}));
        }
        routing_rules.push(json!({"inboundTag":["tun-in"],"outboundTag":if plan.default_vpn {"proxy"} else {"direct"},"ruleTag":if plan.default_vpn {"tun-all-vpn"} else {"tun-unselected-direct"}}));
    }

    // TUN supplies the packet's destination IP. A sniffed Host/SNI, including
    // localhost or *.local, must not grant DIRECT or replace that IP via DNS.
    let domain_strategy = "AsIs";

    let direct_outbound = if let Some(ip) = send_through_ip {
        json!({
            "tag": "direct",
            "protocol": "freedom",
            "settings": {},
            "sendThrough": ip
        })
    } else {
        json!({
            "tag": "direct",
            "protocol": "freedom",
            "settings": {}
        })
    };

    let log_object = if runtime_log_path.is_some() {
        json!({
            "loglevel": "error",
            "error": "",
            "access": ""
        })
    } else {
        json!({
            "loglevel": "error"
        })
    };

    let dns_query_strategy = if ip_stack == "ipv6" {
        "UseIPv6"
    } else {
        "UseIPv4"
    };

    if let Some(full_config) = template.full_config.as_ref() {
        let block_outbound = json!({
            "tag": "block",
            "protocol": "blackhole",
            "settings": {}
        });

        if let Some(mut full_runtime_config) = build_from_full_xray_config_template(
            template,
            full_config,
            inbounds.clone(),
            routing_rules.clone(),
            direct_outbound.clone(),
            block_outbound,
            FullConfigAdapterSettings {
                log_object: log_object.clone(),
                domain_strategy,
                dns_query_strategy,
                send_through_ip,
            },
        ) {
            migrate_legacy_outbound_dialers(&mut full_runtime_config)?;
            validate_runtime_transport_fields(&full_runtime_config)?;
            return Ok((full_runtime_config, plan, routing_exclusion_plan));
        }
        return Err("Не удалось применить client adapter к полному Xray config; неполный fallback запрещён.".into());
    }

    let config = json!({
        "log": log_object,
        "dns": {
            "queryStrategy": dns_query_strategy,
            "servers": ["1.1.1.1", "8.8.8.8", "localhost"]
        },
        "api": {
            "tag": "api",
            "services": ["StatsService"]
        },
        "policy": {
            "levels": {
                "0": {
                    "statsUserUplink": true,
                    "statsUserDownlink": true
                }
            },
            "system": {
                "statsInboundUplink": true,
                "statsInboundDownlink": true,
                "statsOutboundUplink": true,
                "statsOutboundDownlink": true
            }
        },
        "stats": {},
        "inbounds": inbounds,
        "routing": {
            "domainStrategy": domain_strategy,
            "rules": routing_rules
        },
        "outbounds": [
            outbound,
            direct_outbound,
            {
                "tag": "block",
                "protocol": "blackhole",
                "settings": {}
            }
        ]
    });
    validate_runtime_transport_fields(&config)?;
    Ok((config, plan, routing_exclusion_plan))
}

pub(crate) fn value_as_valid_port(value: &Value) -> Option<u16> {
    value
        .as_u64()
        .filter(|port| (1..=65535).contains(port))
        .map(|port| port as u16)
}

pub(crate) fn extract_outbound_address_and_port(
    template: &RuntimeTemplate,
) -> (Option<String>, u16) {
    let default_port = 443_u16;
    let settings = template.outbound.get("settings");

    // Xray's Hysteria v2 client uses one flat endpoint, not vnext/servers.
    if template.outbound["protocol"] == "hysteria" {
        let server = &template.outbound["settings"];
        if template.protocol == "hysteria2" && server["version"] == 2 {
            if let Some(port) = value_as_valid_port(&server["port"]) {
                return (value_string_field(server, "address"), port);
            }
        }
        return (None, default_port);
    }

    if let Some(vnext) = settings
        .and_then(|value| value.get("vnext"))
        .and_then(|value| value.as_array())
        .and_then(|items| items.first())
    {
        let address = vnext
            .get("address")
            .and_then(|value| value.as_str())
            .map(|value| value.to_string());
        let port = vnext
            .get("port")
            .and_then(value_as_valid_port)
            .unwrap_or(default_port);
        return (address, port);
    }

    if let Some(server) = settings
        .and_then(|value| value.get("servers"))
        .and_then(|value| value.as_array())
        .and_then(|items| items.first())
    {
        let address = server
            .get("address")
            .and_then(|value| value.as_str())
            .map(|value| value.to_string());
        let port = server
            .get("port")
            .and_then(value_as_valid_port)
            .unwrap_or(default_port);
        return (address, port);
    }

    (None, default_port)
}

#[test]
fn endpoint_resolution_failure_is_not_reported_as_empty_ipv4_success() {
    // Invalid literal input fails before any system DNS call.
    let result = resolve_ipv4_addresses("", 443);
    assert!(
        format!("{result:?}").contains("Invalid socket endpoint"),
        "the resolver error must survive the IPv4 projection, not become an empty successful list"
    );
}

pub(crate) fn config_preflight_projection(config: &Value) -> Result<Value, String> {
    let inbounds = config
        .get("inbounds")
        .and_then(Value::as_array)
        .ok_or("CONFIG_PREFLIGHT_INBOUNDS_INVALID")?;
    for inbound in inbounds {
        let object = inbound
            .as_object()
            .ok_or("CONFIG_PREFLIGHT_INBOUNDS_INVALID")?;
        let protocol = object
            .get("protocol")
            .and_then(Value::as_str)
            .ok_or("CONFIG_PREFLIGHT_INBOUNDS_INVALID")?;
        if object
            .keys()
            .any(|name| xray_json_field_matches(name, "protocol") && name != "protocol")
            || protocol.eq_ignore_ascii_case("tun") && protocol != "tun"
        {
            return Err("CONFIG_PREFLIGHT_INBOUNDS_INVALID".into());
        }
    }
    let mut projection = config.clone();
    projection["inbounds"] = json!(inbounds
        .iter()
        .filter(|inbound| inbound["protocol"] != "tun")
        .collect::<Vec<_>>());
    Ok(projection)
}

#[test]
fn preflight_projection_omits_only_tun_and_never_mutates_the_runtime_graph() {
    let original = json!({"inbounds":[{"protocol":"tun","tag":"tun","settings":{"name":"vkarmani-tun"}},{"protocol":"http","tag":"http","port":10809}],
        "dns":{"servers":["localhost"]},"outbounds":[{"tag":"proxy","protocol":"freedom"}],
        "routing":{"rules":[{"inboundTag":["tun"],"outboundTag":"proxy"}]}});
    let before = original.clone();
    let projection = config_preflight_projection(&original).unwrap();
    assert_eq!(original, before);
    assert_eq!(
        projection["inbounds"],
        json!([{"protocol":"http","tag":"http","port":10809}])
    );
    for key in ["dns", "routing", "outbounds"] {
        assert_eq!(projection[key], original[key]);
    }
    assert_eq!(original["inbounds"][0]["protocol"], "tun");
}
#[test]
fn preflight_projection_refuses_ambiguous_tun_protocols_without_constructing_them() {
    for config in [
        json!(null),
        json!({}),
        json!({"inbounds":[null]}),
        json!({"inbounds":[{}]}),
        json!({"inbounds":[{"protocol":"TUN"}]}),
        json!({"inbounds":[{"protocol":"http","Protocol":"tun"}]}),
    ] {
        assert!(config_preflight_projection(&config).is_err());
    }
}

pub(crate) fn resolve_ipv4_addresses(host: &str, port: u16) -> Result<Vec<String>, String> {
    ipv4_endpoint_addresses(resolve_socket_addresses(host, port))
}

fn ipv4_endpoint_addresses(
    resolution: Result<Vec<std::net::SocketAddr>, String>,
) -> Result<Vec<String>, String> {
    let mut addresses = Vec::new();
    for addr in resolution? {
        if !addr.ip().is_ipv4() {
            continue;
        }
        let ip = addr.ip().to_string();
        if !addresses.iter().any(|item| item == &ip) {
            addresses.push(ip);
        }
    }
    if addresses.is_empty() {
        return Err("TUN_ENDPOINT_NO_IPV4: TUN requires an IPv4 endpoint; use Proxy for an IPv6-only endpoint.".into());
    }
    Ok(addresses)
}

#[test]
fn endpoint_ipv4_projection_keeps_dns_failures_distinct_and_deduplicates_without_network() {
    for error in [
        "DNS_TIMEOUT: resolution deadline",
        "DNS_BUSY: bounded resolver workers exhausted",
        "DNS_RESOLUTION_FAILED",
    ] {
        assert_eq!(
            ipv4_endpoint_addresses(Err(error.into())).unwrap_err(),
            error
        );
    }
    assert!(
        ipv4_endpoint_addresses(Ok(vec!["[2001:db8::1]:443".parse().unwrap()]))
            .unwrap_err()
            .starts_with("TUN_ENDPOINT_NO_IPV4")
    );
    let items = [
        "192.0.2.1:443",
        "[2001:db8::1]:443",
        "192.0.2.1:443",
        "192.0.2.2:443",
    ]
    .into_iter()
    .map(|value| value.parse().unwrap())
    .collect();
    assert_eq!(
        ipv4_endpoint_addresses(Ok(items)).unwrap(),
        vec!["192.0.2.1", "192.0.2.2"]
    );
}

#[cfg(target_os = "windows")]
pub(crate) fn default_route_snapshot() -> Result<DefaultRouteSnapshot, String> {
    read_physical_binding()
}

// Windows Xray flushes the DNS cache when applying adapter DNS. Resolving
// the VPN peer again through that adapter can wait on the tunnel being built.
// Only replace independent RAW VLESS dial targets for this connection.
// The authenticated name, the subscription and all other DNS remain unchanged.
#[cfg(any(test, target_os = "windows"))]
mod tun_peer {
    use super::*;

    fn canonical(obj: &Value, fields: &[&str]) -> bool {
        obj.as_object().is_some_and(|map| {
            map.keys().all(|key| {
                !fields
                    .iter()
                    .any(|field| key != *field && xray_json_field_matches(key, field))
            })
        })
    }
    fn has(obj: &Value, field: &str) -> bool {
        obj.as_object()
            .is_some_and(|map| map.keys().any(|name| xray_json_field_matches(name, field)))
    }

    fn simple_local(entry: &Value) -> bool {
        canonical(entry, &["protocol", "settings", "streamSettings"])
            && !has(entry, "proxySettings")
            && !has(&entry["settings"], "redirect")
            && !entry.get("streamSettings").is_some_and(|ss| {
                !canonical(ss, &["sockopt"]) || has(&ss["sockopt"], "dialerProxy")
            })
            && matches!(
                entry["protocol"].as_str(),
                Some("freedom" | "blackhole" | "dns")
            )
    }

    fn raw_endpoint(peer: &Value) -> Option<(&str, u16)> {
        let stream = &peer["streamSettings"];
        let security = match stream["security"].as_str() {
            Some("reality") => "realitySettings",
            Some("tls") => "tlsSettings",
            _ => return None,
        };
        let Some([node]) = peer["settings"]["vnext"].as_array().map(Vec::as_slice) else {
            return None;
        };
        let host = node["address"].as_str()?;
        // A stream method or address can override the dial target. The TLS
        // sentinel resolves dynamically and cannot supply an explicit SNI.
        if peer["protocol"] != "vless"
            || !matches!(stream["network"].as_str(), None | Some("" | "tcp" | "raw"))
            || ["method", "address", "port"]
                .iter()
                .any(|key| has(stream, key))
            || !stream[security]["serverName"]
                .as_str()
                .is_some_and(|s| !s.trim().is_empty() && !s.eq_ignore_ascii_case("fromMitm"))
            || host.parse::<std::net::IpAddr>().is_ok()
            || !canonical(
                peer,
                &[
                    "protocol",
                    "settings",
                    "proxySettings",
                    "streamSettings",
                    "targetStrategy",
                ],
            )
            || !canonical(&peer["settings"], &["vnext", "address"])
            || !canonical(node, &["address", "port"])
            || !canonical(stream, &["network", "security", "sockopt", security])
            || !canonical(&stream[security], &["serverName"])
            || peer.get("proxySettings").is_some()
            || peer.get("targetStrategy").is_some()
            || peer["settings"].get("address").is_some()
            || stream["sockopt"].as_object().is_some_and(|socket| {
                socket.keys().any(|key| {
                    ["dialerProxy", "domainStrategy", "addressPortStrategy"]
                        .iter()
                        .any(|field| xray_json_field_matches(key, field))
                })
            })
        {
            return None;
        }
        Some((host, value_as_valid_port(&node["port"])?))
    }

    fn public_ip(addresses: &[String]) -> Option<&str> {
        let [ip] = addresses else { return None };
        (!is_forbidden_ipv4(ip.parse().ok()?)).then_some(ip)
    }

    // A two-peer Auto graph can bootstrap with just one additional bounded
    // lookup. Require both peers in the same pool and no chained or local target.
    fn auto_pair<'a>(graph: &Value, peers: &'a [Value]) -> Option<(usize, &'a str, u16)> {
        let routing = &graph["routing"];
        let [group] = routing["balancers"].as_array()?.as_slice() else {
            return None;
        };
        let selectors = group["selector"].as_array()?;
        let rules = routing["rules"].as_array()?;
        if !canonical(routing, &["balancers", "rules"])
            || !canonical(group, &["selector", "tag", "fallbackTag"])
            || rules
                .iter()
                .any(|rule| !canonical(rule, &["balancerTag", "outboundTag"]))
            || !rules.iter().any(|r| r["balancerTag"] == group["tag"])
            || selectors
                .iter()
                .any(|s| s.as_str().map_or(true, str::is_empty))
        {
            return None;
        }
        let fallback = match &group["fallbackTag"] {
            Value::Null => "",
            tag => tag.as_str()?,
        };
        let mut matched_fallback = fallback.is_empty();
        let mut other = None;
        for (i, peer) in peers.iter().enumerate() {
            let tag = peer["tag"].as_str()?;
            if tag.is_empty() || !canonical(peer, &["tag"]) {
                return None;
            }
            let selected = selectors
                .iter()
                .any(|s| s.as_str().is_some_and(|prefix| tag.starts_with(prefix)));
            if simple_local(peer) {
                if selected || (tag == fallback && peer["protocol"] != "blackhole") {
                    return None;
                }
            } else {
                let (host, port) = raw_endpoint(peer)?;
                if !selected
                    || other.is_some()
                    || !host.contains('.')
                    || host.len() > 253
                    || !host.split('.').all(is_valid_domain_label)
                    || !host.bytes().any(|c| c.is_ascii_alphabetic())
                    || is_forbidden_remote_host_label(host)
                {
                    return None;
                }
                if i != 0 {
                    other = Some((i, host, port));
                }
            }
            matched_fallback |= tag == fallback;
        }
        other.filter(|_| matched_fallback)
    }

    pub(super) fn pin_tun_peer_with(
        config: &mut Value,
        template: &RuntimeTemplate,
        addresses: &[String],
        resolve: impl FnOnce(&str, u16) -> Result<Vec<String>, String>,
    ) {
        let Some(ip) = public_ip(addresses) else {
            return;
        };
        let Some((host, _)) = raw_endpoint(&template.outbound) else {
            return;
        };
        let Some(runtime) = config.get_mut("outbounds").and_then(Value::as_array_mut) else {
            return;
        };
        let matches = |index: usize, peer: &Value| {
            runtime.get(index).is_some_and(|out| {
                let tag_matches = template.full_config.as_ref().map_or(true, |graph| {
                    out["tag"] == peer["tag"]
                        || (index == 0
                            && template.profile_kind.as_deref() != Some("auto")
                            && outbound_tag(peer).is_none()
                            && out["tag"] == format!("{}default", adapter_namespace(graph)))
                });
                tag_matches
                    && out["protocol"] == peer["protocol"]
                    && out["settings"] == peer["settings"]
            })
        };
        if !matches(0, &template.outbound) {
            return;
        }
        if let Some(graph) = &template.full_config {
            let Some(peers) = graph["outbounds"].as_array() else {
                return;
            };
            if peers.first() != Some(&template.outbound)
                || !canonical(graph, &["outbounds", "routing"])
            {
                return;
            }
            if template.profile_kind.as_deref() == Some("auto") {
                let Some((i, name, port)) = auto_pair(graph, peers) else {
                    return;
                };
                if !matches(i, &peers[i]) {
                    return;
                }
                let second = if host.eq_ignore_ascii_case(name) {
                    ip.to_owned()
                } else {
                    let Ok(ips) = resolve(name, port) else {
                        return;
                    };
                    let Some(address) = public_ip(&ips) else {
                        return;
                    };
                    address.to_owned()
                };
                // Both runtime entries and both DNS results are verified before
                // either dial target changes. No other part of the graph is edited.
                runtime[i]["settings"]["vnext"][0]["address"] = json!(second);
            } else if !matches!(
                template.profile_kind.as_deref(),
                Some("configuration" | "node")
            ) || !peers[1..].iter().all(simple_local)
                || graph.get("routing").is_some_and(|routing| {
                    !canonical(routing, &["balancers"])
                        || routing
                            .get("balancers")
                            .is_some_and(|items| !items.as_array().is_some_and(Vec::is_empty))
                })
            {
                return;
            }
        } else if template.profile_kind.as_deref() == Some("auto") {
            return;
        }
        runtime[0]["settings"]["vnext"][0]["address"] = json!(ip);
    }
}

#[cfg(any(test, target_os = "windows"))]
use tun_peer::pin_tun_peer_with;

#[cfg(any(test, target_os = "windows"))]
pub(crate) fn pin_tun_peer(config: &mut Value, template: &RuntimeTemplate, addresses: &[String]) {
    pin_tun_peer_with(config, template, addresses, resolve_ipv4_addresses);
}

pub(crate) fn bind_tun_outbounds(config: &mut Value, interface: &str) -> Result<(), String> {
    if interface.is_empty()
        || interface == TUN_INTERFACE_NAME
        || interface.len() > 256
        || interface.contains('\0')
    {
        return Err("TUN_BINDING_INVALID: invalid outbound interface".into());
    }
    let inbounds = config["inbounds"]
        .as_array_mut()
        .ok_or("Missing TUN inbounds")?;
    for inbound in inbounds.iter_mut().filter(|v| v["protocol"] == "tun") {
        inbound["settings"]["autoOutboundsInterface"] = json!(interface);
    }
    for outbound in config["outbounds"]
        .as_array_mut()
        .ok_or("Missing TUN outbounds")?
    {
        if matches!(
            outbound["protocol"].as_str(),
            Some("blackhole" | "loopback")
        ) {
            continue;
        }
        let map = outbound.as_object_mut().ok_or("Missing outbound object")?;
        let stream = map
            .entry("streamSettings")
            .or_insert(json!({}))
            .as_object_mut()
            .ok_or("Incompatible TUN stream settings")?;
        let sockopt = stream
            .entry("sockopt")
            .or_insert(json!({}))
            .as_object_mut()
            .ok_or("Incompatible TUN socket settings")?;
        if sockopt
            .get("interface")
            .is_some_and(|v| v.as_str() != Some(interface))
        {
            return Err(
                "TUN_BINDING_CONFLICT: provider interface conflicts with client adapter".into(),
            );
        }
        sockopt.insert("interface".into(), json!(interface));
    }
    Ok(())
}

#[cfg(test)]
mod tun_policy_tests {
    use super::*;
    #[cfg(target_os = "windows")]
    #[test]
    fn original_default_route_snapshot_is_read_only() {
        let _fixture = HELPER_TEST_LOCK.lock().unwrap();
        let snapshot = default_route_snapshot().expect("Read-only original route snapshot");
        assert!(snapshot.interface_index > 0);
        assert_ne!(snapshot.interface_alias, TUN_INTERFACE_NAME);
        assert!(snapshot.source_ip.parse::<Ipv4Addr>().is_ok());
    }
    #[test]
    fn selected_vpn_unselected_direct_and_explicit_physical_binding() {
        let template = RuntimeTemplate {
            family: "xray".into(),
            protocol: "vless".into(),
            outbound: json!({"protocol":"vless","settings":{"vnext":[{"address":"vpn.example","port":443,"users":[{"id":"00000000-0000-4000-8000-000000000001"}]}]}}),
            remarks: None,
            full_config: None,
            primary_outbound_tag: None,
            profile_kind: None,
        };
        let entries = vec![SplitTunnelEntryPayload {
            kind: "app".into(),
            value: "example.exe".into(),
            enabled: true,
            policy: None,
        }];
        let (mut config, _, _) = build_xray_config(
            &template,
            "tun",
            "ipv4",
            Some("192.0.2.20"),
            &entries,
            None,
            None,
        )
        .unwrap();
        bind_tun_outbounds(&mut config, "Ethernet").unwrap();
        let rules = config["routing"]["rules"].as_array().unwrap();
        let selected = rules
            .iter()
            .find(|r| r["ruleTag"] == "tun-selected-processes")
            .unwrap();
        assert_eq!(selected["outboundTag"], "proxy");
        let direct = rules
            .iter()
            .find(|r| r["ruleTag"] == "tun-unselected-direct")
            .unwrap();
        assert_eq!(direct["outboundTag"], "direct");
        assert!(direct.get("process").is_none());
        let ipv6 = rules
            .iter()
            .find(|r| r["ruleTag"] == "tun-selected-ipv6-guard")
            .unwrap();
        assert_eq!(ipv6["process"], selected["process"]);
        assert!(!rules.iter().any(|r| r["ruleTag"] == "tun-ipv6-leak-guard"
            || r["ruleTag"] == "tun-unselected-public-block"));
        assert_eq!(
            config["inbounds"]
                .as_array()
                .unwrap()
                .iter()
                .find(|v| v["protocol"] == "tun")
                .unwrap()["settings"]["autoOutboundsInterface"],
            "Ethernet"
        );
        assert!(config["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|o| o["protocol"] != "blackhole")
            .all(|o| o["streamSettings"]["sockopt"]["interface"] == "Ethernet"));
        assert!(bind_tun_outbounds(&mut config, TUN_INTERFACE_NAME).is_err());
        assert!(bind_tun_outbounds(&mut config, "Wi-Fi")
            .unwrap_err()
            .starts_with("TUN_BINDING_CONFLICT"));
    }
}

#[cfg(test)]
mod fragment_compat_tests {
    use super::*;
    fn template(config: Value) -> RuntimeTemplate {
        RuntimeTemplate {
            family: "xray".into(),
            protocol: "vless".into(),
            outbound: config["outbounds"][0].clone(),
            full_config: Some(config),
            remarks: None,
            primary_outbound_tag: Some("pool-raw".into()),
            profile_kind: Some("auto".into()),
        }
    }
    fn fixture() -> Value {
        serde_json::from_str(include_str!(
            "../../tests/fixtures/xray/fragment-compat.json"
        ))
        .unwrap()
    }

    #[test]
    fn tun_host_addresses_and_dns_follow_adapter_policy_without_core_routes() {
        let mut source = fixture();
        source.as_object_mut().unwrap().remove("dns");
        let provider_dns = json!({"servers":["9.9.9.9"], "queryStrategy":"UseIPv4"});
        source["DNS"] = provider_dns.clone();
        source["routing"]["domainStrategy"] = json!("IPOnDemand");
        let input = template(source);
        for (mode, default_vpn) in [("tun", true), ("tun", false), ("proxy", false)] {
            let plan = SplitTunnelRulePlan {
                process_matches: vec!["synthetic".into()],
                direct_process_matches: vec![],
                resolved_apps: 1,
                resolved_services: 0,
                skipped_notes: vec![],
                default_vpn,
            };
            let (runtime, _, _) =
                build_xray_config_with_plan(&input, mode, "ipv4", None, Some(plan), None, None)
                    .unwrap();
            let tun = runtime["inbounds"]
                .as_array()
                .unwrap()
                .iter()
                .find(|v| v["protocol"] == "tun");
            if mode == "tun" {
                let settings = &tun.unwrap()["settings"];
                assert_eq!(
                    settings["gateway"],
                    json!([TUN_GATEWAY_IPV4, TUN_GATEWAY_IPV6])
                );
                assert_eq!(settings["MTU"], TUN_MTU);
                assert_eq!(settings["autoSystemRoutingTable"], json!([]));
                assert!(settings.get("autoSystemWfpBlockLeak").is_none());
                assert_eq!(
                    settings["dns"],
                    if default_vpn {
                        json!(TUN_DNS)
                    } else {
                        json!([])
                    }
                );
            } else {
                assert!(tun.is_none());
            }
            assert_eq!(runtime["DNS"], provider_dns);
            assert!(runtime.get("dns").is_none());
            assert_eq!(runtime["routing"]["domainStrategy"], "IPOnDemand");
        }
        assert_eq!(
            TunInterfacePlan {
                ipv6_guard: false,
                adapter_dns: false
            }
            .gateways(),
            &[TUN_GATEWAY_IPV4]
        );
    }

    #[test]
    fn provider_protocol_rules_preserve_sniffing_at_the_second_routing_pass() {
        let mut source = fixture();
        for mode in ["proxy", "tun"] {
            for needs_protocol in [false, true] {
                source["routing"]["rules"] = if needs_protocol {
                    json!([{"type":"field","Protocol":["http"],"outboundTag":"pool-raw"}])
                } else {
                    json!([{"type":"field","network":"tcp","outboundTag":"pool-raw"}])
                };
                let (runtime, _, _) = build_xray_config(
                    &template(source.clone()),
                    mode,
                    "ipv4",
                    None,
                    &[],
                    None,
                    None,
                )
                .unwrap();
                let inbounds = runtime["inbounds"].as_array().unwrap();
                let outbounds = runtime["outbounds"].as_array().unwrap();
                for ingress in ["socks", "http", "tun"] {
                    let suffix = format!("vkarmani.dispatch-{ingress}");
                    let outbound = outbounds
                        .iter()
                        .find(|item| {
                            item["protocol"] == "loopback"
                                && item["tag"]
                                    .as_str()
                                    .is_some_and(|tag| tag.ends_with(&suffix))
                        })
                        .expect("client dispatch outbound");
                    let inbound = inbounds.iter().find(|inbound| {
                        inbound["tag"]
                            .as_str()
                            .is_some_and(|tag| tag.ends_with(&format!("{ingress}-in")))
                    });
                    if let Some(inbound) = inbound.filter(|_| needs_protocol) {
                        assert_eq!(outbound["settings"]["sniffing"], inbound["sniffing"]);
                        assert_eq!(outbound["settings"]["sniffing"]["routeOnly"], true);
                    } else {
                        assert!(outbound["settings"].get("sniffing").is_none());
                    }
                }
            }
        }
    }
    #[test]
    fn ordered_masks_and_reality_remain_unchanged_in_proxy_and_tun() {
        let original = fixture();
        for mode in ["proxy", "tun"] {
            let input = template(original.clone());
            let (runtime, _, _) =
                build_xray_config(&input, mode, "ipv4", None, &[], None, None).unwrap();
            for i in 0..4 {
                assert_eq!(runtime["outbounds"][i], original["outbounds"][i]);
            }
            assert_eq!(
                runtime["routing"]["balancers"],
                original["routing"]["balancers"]
            );
            assert_eq!(runtime["futureExtension"], original["futureExtension"]);
            assert_eq!(input.full_config.as_ref().unwrap(), &original);
        }
    }
    #[test]
    fn invalid_fragment_fields_fail_without_values_or_mask_removal() {
        for (field, value) in [
            ("lengths", json!([])),
            ("lengths", json!(null)),
            ("lengths", json!([0, 64])),
            ("lengths", json!(["0-10"])),
            ("lengths", json!([false])),
            ("delays", json!(["private-provider-value"])),
            ("delays", json!([-1])),
            ("packets", json!("0-3")),
            ("maxSplit", json!(-1)),
        ] {
            let mut original = fixture();
            original["outbounds"][0]["streamSettings"]["finalmask"]["tcp"][0]["settings"][field] =
                value;
            let input = template(original.clone());
            let error = build_xray_config(&input, "proxy", "ipv4", None, &[], None, None)
                .err()
                .expect("unsupported fragment must fail");
            assert!(error.contains(&format!("settings.{field}")), "{error}");
            assert!(!error.contains("private-provider-value"));
            assert_eq!(input.full_config.as_ref().unwrap(), &original);
        }
    }
    #[test]
    fn constant_sequences_legacy_ranges_and_conflicts_have_explicit_semantics() {
        for settings in [
            json!({"length":64,"delay":0,"packets":"tlshello","maxSplit":"3","extension":{"keep":true}}),
            json!({"lengths":["100-50","50-100"],"delays":[0,"0"],"packets":"tlshello","maxSplit":"3","extension":{"keep":true}}),
        ] {
            let mut source = fixture();
            source["outbounds"][0]["streamSettings"]["finalmask"]["tcp"][0]["settings"] =
                settings.clone();
            let input = template(source.clone());
            let (runtime, _, _) =
                build_xray_config(&input, "proxy", "ipv4", None, &[], None, None).unwrap();
            let actual =
                &runtime["outbounds"][0]["streamSettings"]["finalmask"]["tcp"][0]["settings"];
            assert_eq!(actual, &settings);
            assert_eq!(input.full_config.as_ref().unwrap(), &source);
        }
        for (plural, singular) in [("lengths", "length"), ("delays", "Delay")] {
            let mut source = fixture();
            source["outbounds"][0]["streamSettings"]["finalmask"]["tcp"][0]["settings"][singular] =
                json!(10);
            let error =
                build_xray_config(&template(source), "proxy", "ipv4", None, &[], None, None)
                    .err()
                    .unwrap();
            assert!(error.contains(&format!("settings.{plural}: conflicts")));
        }
    }
    #[test]
    fn simple_outbound_preserves_spider_path_and_rejects_malformed_paths_before_xray() {
        let source = fixture();
        let mut input = template(source);
        input.full_config = None;
        let path = "/synthetic path?a=x%26y&b=%3D+%25 ";
        let reality = |outbound: &Value| outbound["streamSettings"]["realitySettings"].clone();
        for spider in [None, Some(json!("")), Some(json!(path))] {
            let settings = input.outbound["streamSettings"]["realitySettings"]
                .as_object_mut()
                .unwrap();
            if let Some(value) = &spider {
                settings.insert("spiderX".into(), value.clone());
            } else {
                settings.remove("spiderX");
            }
            let (runtime, _, _) =
                build_xray_config(&input, "proxy", "ipv4", None, &[], None, None).unwrap();
            let outbound = runtime["outbounds"]
                .as_array()
                .unwrap()
                .iter()
                .find(|v| v["protocol"] == "vless")
                .unwrap();
            assert_eq!(reality(outbound).get("spiderX"), spider.as_ref());
            assert_eq!(
                outbound["streamSettings"]["finalmask"],
                input.outbound["streamSettings"]["finalmask"]
            );
        }
        for invalid in [
            json!(null),
            json!("relative"),
            json!("/private%zz"),
            json!("/private%"),
            json!("//private%2f"),
            json!("/private\r"),
        ] {
            input.outbound["streamSettings"]["realitySettings"]["spiderX"] = invalid;
            let error = build_xray_config(&input, "proxy", "ipv4", None, &[], None, None)
                .err()
                .unwrap();
            assert!(error.contains("realitySettings.spiderX"));
            assert!(!error.contains("private"));
        }
    }

    #[test]
    fn tun_ip_rules_use_the_original_destination_with_route_only_sniffing() {
        let mut input = template(fixture());
        for full in [true, false] {
            if !full {
                input.full_config = None;
            }
            let (runtime, _, _) =
                build_xray_config(&input, "tun", "ipv4", None, &[], None, None).unwrap();
            let tun = runtime["inbounds"]
                .as_array()
                .unwrap()
                .iter()
                .find(|inbound| inbound["protocol"] == "tun")
                .unwrap();
            assert_eq!(tun["sniffing"]["routeOnly"], true);
            assert_eq!(runtime["routing"]["domainStrategy"], "AsIs");
        }
    }

    fn raw_auto_pair() -> Value {
        let mut graph = fixture();
        let mut first = graph["outbounds"][0].clone();
        first["settings"]["vnext"][0]["address"] = json!("one.example");
        let mut second = first.clone();
        second["tag"] = json!("pool-second");
        second["settings"]["vnext"][0]["address"] = json!("two.example");
        second["settings"]["vnext"][0]["port"] = json!(8443);
        second["streamSettings"]
            .as_object_mut()
            .unwrap()
            .remove("finalmask");
        graph["outbounds"] = json!([
            first,
            {"tag": "direct", "protocol": "freedom", "settings": {}},
            second,
            {"tag": "drop", "protocol": "blackhole"}
        ]);
        graph["routing"]["balancers"][0]["fallbackTag"] = json!("drop");
        graph
    }

    #[test]
    fn tun_peer_recognizes_the_generated_default_tag_for_an_ordinary_node() {
        for tag in [None, Some("")] {
            let mut first = raw_auto_pair()["outbounds"][0].clone();
            if let Some(value) = tag {
                first["tag"] = json!(value);
            } else {
                first.as_object_mut().unwrap().remove("tag");
            }
            let source = json!({"outbounds":[first],"routing":{"rules":[]}});
            let mut input = template(source.clone());
            input.primary_outbound_tag = None;
            input.profile_kind = Some("configuration".into());
            validate_runtime_template(&input).unwrap();
            let (mut cfg, _, _) =
                build_xray_config(&input, "tun", "ipv4", Some("192.0.2.1"), &[], None, None)
                    .unwrap();
            bind_tun_outbounds(&mut cfg, "Ethernet").unwrap();
            let mut expected = cfg.clone();
            expected["outbounds"][0]["settings"]["vnext"][0]["address"] = json!("9.9.9.9");
            pin_tun_peer(&mut cfg, &input, &["9.9.9.9".to_string()]);
            assert_eq!(
                cfg["outbounds"][0]["settings"]["vnext"][0]["address"],
                "9.9.9.9"
            );
            assert_eq!(cfg, expected);
            assert_eq!(input.full_config.as_ref(), Some(&source));
        }
    }

    #[test]
    fn tun_peer_bootstraps_both_explicit_sni_auto_dials_as_one_change() {
        let graph = raw_auto_pair();
        let input = template(graph.clone());
        validate_runtime_template(&input).unwrap();
        let (mut cfg, _, _) =
            build_xray_config(&input, "tun", "ipv4", Some("192.0.2.1"), &[], None, None).unwrap();
        bind_tun_outbounds(&mut cfg, "Ethernet").unwrap();
        let mut expected = cfg.clone();
        expected["outbounds"][0]["settings"]["vnext"][0]["address"] = json!("9.9.9.9");
        expected["outbounds"][2]["settings"]["vnext"][0]["address"] = json!("8.8.4.4");
        pin_tun_peer_with(&mut cfg, &input, &["9.9.9.9".into()], |host, port| {
            assert_eq!((host, port), ("two.example", 8443));
            Ok(vec!["8.8.4.4".into()])
        });
        assert_eq!(
            cfg["outbounds"][0]["settings"]["vnext"][0]["address"],
            "9.9.9.9"
        );
        assert_eq!(
            cfg["outbounds"][2]["settings"]["vnext"][0]["address"],
            "8.8.4.4"
        );
        assert_eq!(cfg, expected);
        assert_eq!(input.full_config.as_ref(), Some(&graph));
    }

    #[test]
    fn tun_peer_never_partly_rewrites_an_ambiguous_auto_graph() {
        let graph = raw_auto_pair();
        let input = template(graph.clone());
        let first = &["9.9.9.9".to_string()];
        for result in [
            Err("DNS_TIMEOUT".into()),
            Ok(vec![]),
            Ok(vec!["9.9.9.10".into(), "8.8.4.4".into()]),
            Ok(vec!["192.168.1.1".into()]),
            Ok(vec!["::1".into()]),
        ] {
            let mut cfg = graph.clone();
            pin_tun_peer_with(&mut cfg, &input, first, |_, _| result);
            assert_eq!(cfg, graph);
        }
        let no_query = |_: &str, _: u16| panic!("unexpected lookup");
        for (path, key, value) in [
            ("/routing/balancers/0", "selector", json!(["pool-raw"])),
            ("/routing/balancers/0", "selector", json!(["pool-", "dir"])),
            ("/routing/balancers/0", "fallbackTag", json!("direct")),
            ("/routing/balancers/0", "Selector", json!([""])),
            ("/routing/rules/1", "balancertag", json!("other")),
            ("/routing/rules/1", "OutboundTag", json!("direct")),
            (
                "/outbounds/1/settings",
                "Redirect",
                json!("other.example:443"),
            ),
            ("/outbounds/2", "proxySettings", json!({"tag":"pool-raw"})),
            (
                "/outbounds/2/streamSettings",
                "sockopt",
                json!({"DialerProxy":"direct"}),
            ),
            ("/outbounds/2/streamSettings", "method", json!("ws")),
            (
                "/outbounds/2/streamSettings",
                "address",
                json!("other.example"),
            ),
            (
                "/outbounds/2/streamSettings/realitySettings",
                "serverName",
                json!(""),
            ),
            (
                "/outbounds/2/settings/vnext/0",
                "address",
                json!("router.lan"),
            ),
            ("/outbounds/2/settings/vnext/0", "address", json!("single")),
            ("/outbounds/2/settings/vnext/0", "Port", json!(123)),
        ] {
            let mut original = graph.clone();
            original.pointer_mut(path).unwrap()[key] = value;
            let mut runtime = original.clone();
            pin_tun_peer_with(&mut runtime, &template(original.clone()), first, no_query);
            assert_eq!(runtime, original, "{path} {key}");
        }
        let mut reordered = graph.clone();
        reordered["outbounds"].as_array_mut().unwrap().swap(1, 2);
        let mut runtime = reordered.clone();
        pin_tun_peer_with(&mut runtime, &input, first, no_query);
        assert_eq!(runtime, reordered);
    }

    #[test]
    fn tun_peer_uses_its_preflight_address_without_changing_tls_or_subscription() {
        let mut source = fixture();
        source["outbounds"].as_array_mut().unwrap().truncate(1);
        source["routing"] = json!({"rules":[]});
        let peer = &mut source["outbounds"][0];
        peer["settings"]["vnext"][0]["address"] = json!("transport.example");
        peer["streamSettings"]["realitySettings"]["serverName"] = json!("front.example");
        let mut input = template(source.clone());
        input.full_config = None;
        input.profile_kind = Some("node".into());
        let policy = SplitTunnelRulePlan {
            process_matches: vec![],
            direct_process_matches: vec![],
            resolved_apps: 0,
            resolved_services: 0,
            skipped_notes: vec![],
            default_vpn: true,
        };
        let (mut runtime, plan, _) = build_xray_config_with_plan(
            &input,
            "tun",
            "ipv4",
            Some("192.0.2.1"),
            Some(policy),
            None,
            None,
        )
        .unwrap();
        assert!(plan.default_vpn);
        let mut expected = runtime.clone();
        let path = "/outbounds/0/settings/vnext/0/address";
        assert_eq!(expected.pointer(path).unwrap(), "transport.example");
        *expected.pointer_mut(path).unwrap() = json!("9.9.9.9");
        bind_tun_outbounds(&mut expected, "Ethernet").unwrap();
        bind_tun_outbounds(&mut runtime, "Ethernet").unwrap();
        pin_tun_peer(&mut runtime, &input, &["9.9.9.9".to_string()]);
        assert_eq!(runtime.pointer(path).unwrap(), "9.9.9.9");
        assert_eq!(runtime, expected);
        assert!(input.full_config.is_none());
        assert_eq!(input.outbound, source["outbounds"][0]);
    }

    #[test]
    fn tun_peer_leaves_ambiguous_names_transports_and_graphs_to_xray() {
        let baseline = fixture();
        let mut input = template(baseline.clone());
        input.profile_kind = Some("node".into());
        input.full_config = None;
        let old = input.outbound.clone();
        let check = |t: &RuntimeTemplate, ips: &[&str]| {
            let original = json!({"outbounds":[t.outbound.clone()]});
            let mut cfg = original.clone();
            pin_tun_peer(
                &mut cfg,
                t,
                &ips.iter().map(|ip| ip.to_string()).collect::<Vec<_>>(),
            );
            assert_eq!(cfg, original);
        };
        check(&input, &["127.0.0.1"]);
        check(&input, &["9.9.9.9", "8.8.8.8"]);
        let one = &["9.9.9.9"];
        for (parent, name, value) in [
            ("/streamSettings/realitySettings", "serverName", json!("")),
            ("/streamSettings", "network", json!("ws")),
            ("/streamSettings", "sockopt", json!({"DialerProxy":"other"})),
            ("", "proxySettings", json!({"tag":"other"})),
            ("/settings/vnext/0", "Address", json!("alias.example")),
            (
                "/settings",
                "vnext",
                json!([old["settings"]["vnext"][0], old["settings"]["vnext"][0]]),
            ),
        ] {
            input.outbound = old.clone();
            input.outbound.pointer_mut(parent).unwrap()[name] = value;
            check(&input, one);
        }
        input.outbound = old;
        input.full_config = Some(baseline);
        check(&input, one);
        input.full_config = None;
        input.profile_kind = Some("auto".into());
        check(&input, one);
    }

    #[test]
    fn tun_peer_does_not_override_transport_selection_or_a_chained_graph() {
        let mut input = template(fixture());
        input.profile_kind = Some("configuration".into());
        let target = input.outbound["tag"].clone();
        let mut changed = Vec::new();
        for (case, stream, tail) in [
            (
                "method",
                json!({"network":"raw","method":"ws","security":"tls","tlsSettings":{"serverName":"front.example"}}),
                json!({}),
            ),
            (
                "alias",
                json!({"Method":"ws","security":"tls","tlsSettings":{"serverName":"front.example"}}),
                json!({}),
            ),
            (
                "dynamic",
                json!({"network":"tcp","security":"tls","tlsSettings":{"serverName":"fromMITM"}}),
                json!({}),
            ),
            (
                "proxy",
                json!(null),
                json!({"proxySettings":{"tag":target}}),
            ),
            (
                "chain",
                json!(null),
                json!({"streamSettings":{"sockopt":{"dialerProxy":target}}}),
            ),
            (
                "chain_alias",
                json!(null),
                json!({"StreamSettings":{"sockopt":{"dialerProxy":target}}}),
            ),
            (
                "redirect",
                json!(null),
                json!({"settings":{"Redirect":"127.0.0.1:8080"}}),
            ),
        ] {
            input.outbound = fixture()["outbounds"][0].clone();
            if !stream.is_null() {
                input.outbound["streamSettings"] = stream;
            }
            let mut direct = json!({"protocol":"freedom","tag":"direct"});
            direct
                .as_object_mut()
                .unwrap()
                .extend(tail.as_object().unwrap().clone());
            let source = json!({"outbounds":[input.outbound,direct]});
            input.full_config = Some(source.clone());
            validate_runtime_template(&input).unwrap();
            let mut output = source.clone();
            pin_tun_peer(&mut output, &input, &["9.9.9.9".to_string()]);
            if output != source {
                changed.push(case);
            }
        }
        assert_eq!(changed, Vec::<&str>::new());
    }

    #[test]
    fn tun_peer_bootstraps_the_same_server_in_an_ordinary_full_config() {
        let mut source = fixture();
        source["outbounds"].as_array_mut().unwrap().truncate(1);
        source["outbounds"][0]["settings"]["vnext"][0]["address"] = json!("transport.example");
        source["outbounds"]
            .as_array_mut()
            .unwrap()
            .push(json!({"protocol":"freedom","tag":"direct","settings":{}}));
        source["routing"] = json!({"domainStrategy":"IPOnDemand","rules":[{"type":"field","ip":["geoip:private"],"outboundTag":"direct"}]});
        source["dns"] = json!({"servers":["1.1.1.1"]});
        source.as_object_mut().unwrap().remove("burstObservatory");
        let mut input = template(source.clone());
        input.profile_kind = Some("configuration".into());
        validate_runtime_template(&input).unwrap();
        let (mut cfg, _, _) =
            build_xray_config(&input, "tun", "ipv4", Some("192.0.2.1"), &[], None, None).unwrap();
        bind_tun_outbounds(&mut cfg, "Ethernet").unwrap();
        let mut target = cfg.clone();
        let path = "/outbounds/0/settings/vnext/0/address";
        assert_eq!(cfg.pointer(path).unwrap(), "transport.example");
        *target.pointer_mut(path).unwrap() = json!("9.9.9.9");
        pin_tun_peer(&mut cfg, &input, &["9.9.9.9".to_string()]);
        assert_eq!(cfg.pointer(path).unwrap(), "9.9.9.9");
        assert_eq!(cfg, target);
        assert_eq!(input.full_config.as_ref(), Some(&source));
        let original = json!({"outbounds":[input.outbound.clone()]});
        for variant in ["balancer", "alias", "chain", "mismatch"] {
            let mut cfg = original.clone();
            let mut graph = source.clone();
            match variant {
                "balancer" => {
                    graph["routing"]["balancers"] = json!([{"tag":"other","selector":["proxy"]}])
                }
                "alias" => graph["Routing"] = json!({"Balancers":[{}]}),
                "chain" => graph["outbounds"][1]["protocol"] = json!("vless"),
                _ => {
                    graph["outbounds"][0]["settings"]["vnext"][0]["address"] =
                        json!("another.example")
                }
            }
            input.full_config = Some(graph);
            pin_tun_peer(&mut cfg, &input, &["9.9.9.9".to_string()]);
            assert_eq!(cfg, original, "{variant}");
        }
    }

    #[test]
    fn tun_ip_on_demand_checks_packet_policy_before_profile_dns() {
        for (section, field) in [("routing", "domainStrategy"), ("Routing", "DOMAINSTRATEGY")] {
            let mut source = fixture();
            source[section][field] = json!("ipOnDemand");
            let input = template(source.clone());
            let exclusions = RoutingExclusionSettingsPayload {
                enabled: true,
                domains: vec!["allowed.example".into()],
                ips: vec!["192.0.2.23".into()],
                ..Default::default()
            };
            for mode in ["tun", "proxy"] {
                let (runtime, _, _) =
                    build_xray_config(&input, mode, "ipv4", None, &[], Some(&exclusions), None)
                        .unwrap();
                assert_eq!(input.full_config.as_ref(), Some(&source));
                assert_eq!(runtime[section][field], "ipOnDemand");
                let rules = runtime["routing"]["rules"].as_array().unwrap();
                let hops = runtime["outbounds"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter(|o| o["tag"] == "__vkarmani.packet-policy")
                    .collect::<Vec<_>>();
                if mode == "proxy" {
                    assert!(hops.is_empty());
                    continue;
                }
                assert_eq!(hops.len(), 1);
                assert_eq!(hops[0]["protocol"], "loopback");
                let tag = &hops[0]["settings"]["inboundTag"];
                assert_eq!(tag, "__vkarmani.policy-tun");
                assert_eq!(rules[0]["inboundTag"], json!(["__vkarmani.tun-in"]));
                assert_eq!(rules[0]["outboundTag"], hops[0]["tag"]);
                assert!(rules[0].get("ip").is_none());
                for name in [
                    "user-domain-direct",
                    "user-ip-direct",
                    "tun-private-direct",
                    "tun-default-ipv6-guard",
                    "tun-all-vpn",
                ] {
                    let rule = rules.iter().find(|r| r["ruleTag"] == name).unwrap();
                    assert!(
                        rule["inboundTag"].as_array().unwrap().contains(tag),
                        "{name}"
                    );
                    assert_ne!(rule["outboundTag"], hops[0]["tag"]);
                }
            }
        }
    }

    #[test]
    fn tun_local_bypass_requires_local_ip_not_a_sniffed_host() {
        let input = template(fixture());
        let exclusions = RoutingExclusionSettingsPayload {
            enabled: true,
            domains: vec!["allowed.example".into()],
            ips: vec!["192.0.2.23".into()],
            ..Default::default()
        };
        for policy in ["all", "selected", "exclude"] {
            let entries = [SplitTunnelEntryPayload {
                kind: "app".into(),
                value: "synthetic.exe".into(),
                enabled: true,
                policy: (policy == "exclude").then(|| "DIRECT".into()),
            }];
            let plan = build_split_tunnel_rule_plan_for_mode(&entries, policy).unwrap();
            let (runtime, _, _) = build_xray_config_with_plan(
                &input,
                "tun",
                "ipv4",
                None,
                Some(plan),
                Some(&exclusions),
                None,
            )
            .unwrap();
            let rules = runtime["routing"]["rules"].as_array().unwrap();
            let tun_rules: Vec<_> = rules
                .iter()
                .filter(|rule| {
                    rule["inboundTag"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|tag| tag == "__vkarmani.tun-in")
                })
                .collect();
            let bypass = tun_rules
                .iter()
                .find(|rule| rule["ruleTag"] == "tun-private-direct")
                .unwrap();
            assert_eq!(bypass["outboundTag"], "__vkarmani.direct");
            let private = bypass["ip"].as_array().unwrap();
            for cidr in ["127.0.0.0/8", "192.168.0.0/16", "::1/128"] {
                assert!(private.contains(&json!(cidr)));
            }
            assert!(tun_rules
                .iter()
                .any(|rule| rule["ip"] == json!(["192.0.2.23"])));
            // Even a genuine *.local Host/SNI does not prove that the IP is local.
            let domains: Vec<_> = tun_rules
                .iter()
                .filter_map(|rule| rule.get("domain"))
                .collect();
            assert_eq!(domains, vec![&json!(["domain:allowed.example"])]);
        }
    }

    #[test]
    fn provider_domain_strategy_survives_case_insensitive_xray_decoding() {
        for key in ["routing", "Routing"] {
            let mut source = fixture();
            source[key]["DOMAINSTRATEGY"] = json!("IPIfNonMatch");
            let input = template(source);
            for mode in ["proxy", "tun"] {
                let (runtime, _, _) =
                    build_xray_config(&input, mode, "ipv4", None, &[], None, None).unwrap();
                assert_eq!(runtime[key]["DOMAINSTRATEGY"], "IPIfNonMatch");
                assert!(runtime["routing"].get("domainStrategy").is_none());
            }
        }
    }

    #[test]
    fn hysteria2_tun_endpoint_uses_the_xray_v2_server_fields() {
        let mut input = template(json!({"outbounds":[{
            "protocol":"hysteria", "settings":{"version":2, "address":"hy.example.invalid", "port":8443}
        }]}));
        input.protocol = "hysteria2".into();
        input.primary_outbound_tag = None;
        validate_runtime_template(&input).unwrap();
        assert_eq!(
            extract_outbound_address_and_port(&input),
            (Some("hy.example.invalid".into()), 8443)
        );
        input.full_config = None;
        input.outbound["settings"]["port"] = json!(0);
        assert_eq!(extract_outbound_address_and_port(&input).0, None);
        input.outbound["settings"]["port"] = json!(8443);
        input.outbound["settings"]["version"] = json!(1);
        assert_eq!(extract_outbound_address_and_port(&input).0, None);
        input.outbound["settings"]["version"] = json!(2);
        input.outbound["protocol"] = json!("vless");
        assert_eq!(extract_outbound_address_and_port(&input).0, None);
    }

    #[test]
    fn independent_nodes_with_missing_tags_use_only_the_selected_outbound() {
        for (first, second) in [(None, None), (None, Some("b")), (Some("a"), None)] {
            let mut source = fixture();
            source["routing"] = json!({"rules":[]});
            source["outbounds"].as_array_mut().unwrap().truncate(2);
            for (outbound, tag) in source["outbounds"]
                .as_array_mut()
                .unwrap()
                .iter_mut()
                .zip([first, second])
            {
                if let Some(tag) = tag {
                    outbound["tag"] = json!(tag);
                } else {
                    outbound.as_object_mut().unwrap().remove("tag");
                }
            }
            let mut input = template(source.clone());
            input.profile_kind = Some("node".into());
            for selected in [0, 1, 0] {
                input.outbound = source["outbounds"][selected].clone();
                input.primary_outbound_tag = outbound_tag(&input.outbound);
                validate_runtime_template(&input).unwrap();
                for (mode, bind) in [("proxy", None), ("tun", Some("192.0.2.20"))] {
                    let (runtime, _, _) =
                        build_xray_config(&input, mode, "ipv4", bind, &[], None, None).unwrap();
                    let fallback = runtime["routing"]["rules"]
                        .as_array()
                        .unwrap()
                        .last()
                        .unwrap();
                    let target = &fallback["outboundTag"];
                    let outbounds = runtime["outbounds"].as_array().unwrap();
                    assert_eq!(&outbounds[selected]["tag"], target);
                    assert_eq!(
                        outbounds
                            .iter()
                            .filter(|outbound| &outbound["tag"] == target)
                            .count(),
                        1
                    );
                    assert_eq!(outbounds[selected]["settings"], input.outbound["settings"]);
                    assert_eq!(outbounds[selected]["sendThrough"].as_str(), bind);
                    assert_eq!(input.full_config.as_ref(), Some(&source));
                }
            }
            input.outbound["settings"]["vnext"][0]["port"] = json!(9443);
            assert!(build_xray_config(&input, "tun", "ipv4", None, &[], None, None).is_err());
        }
    }

    #[test]
    fn independent_node_selection_keeps_transport_chain_and_exact_default_target() {
        let mut source = fixture();
        source["routing"] = json!({"rules":[]});
        source["outbounds"][1]["streamSettings"]["sockopt"] = json!({"dialerProxy":"pool-raw"});
        for selected in 0..3 {
            for mode in ["proxy", "tun"] {
                let mut input = template(source.clone());
                input.profile_kind = Some("node".into());
                input.primary_outbound_tag = source["outbounds"][selected]["tag"]
                    .as_str()
                    .map(String::from);
                input.outbound = source["outbounds"][selected].clone();
                let (runtime, _, _) =
                    build_xray_config(&input, mode, "ipv4", None, &[], None, None).unwrap();
                let rules = runtime["routing"]["rules"].as_array().unwrap();
                let fallback = rules
                    .iter()
                    .find(|r| {
                        r["ruleTag"]
                            .as_str()
                            .is_some_and(|s| s.ends_with("provider-default"))
                    })
                    .unwrap();
                assert_eq!(
                    fallback["outboundTag"],
                    source["outbounds"][selected]["tag"]
                );
                assert_eq!(runtime["outbounds"][1], source["outbounds"][1]);
                assert_eq!(input.full_config.as_ref().unwrap(), &source);
            }
        }
    }
    #[test]
    fn legacy_cascade_migrates_only_equivalent_transports_and_keeps_the_source_graph() {
        let mut source = fixture();
        source["outbounds"][1]["proxySettings"] = json!({"tag":"pool-raw", "transportLayer":true});
        source["outbounds"][1]["streamSettings"]["sockopt"] = json!({"tcpKeepAliveIdle": 60});
        let input = template(source.clone());
        let (runtime, _, _) =
            build_xray_config(&input, "proxy", "ipv4", None, &[], None, None).unwrap();
        let mut expected = source["outbounds"][1].clone();
        expected.as_object_mut().unwrap().remove("proxySettings");
        expected["streamSettings"]["sockopt"]["dialerProxy"] = json!("pool-raw");
        assert_eq!(runtime["outbounds"][1], expected);
        assert_eq!(runtime["outbounds"][0], source["outbounds"][0]);
        assert_eq!(input.full_config.as_ref(), Some(&source));

        source["outbounds"][1]["proxySettings"] = json!({"tag":"pool-raw"});
        let error = build_xray_config(
            &template(source.clone()),
            "proxy",
            "ipv4",
            None,
            &[],
            None,
            None,
        )
        .err()
        .unwrap();
        assert!(error.contains("legacy protocol-layer detour cannot preserve this transport"));
        source["outbounds"][1]["streamSettings"] = json!({"network":"raw", "security":"none"});
        let (runtime, _, _) = build_xray_config(
            &template(source.clone()),
            "proxy",
            "ipv4",
            None,
            &[],
            None,
            None,
        )
        .unwrap();
        assert_eq!(
            runtime["outbounds"][1]["streamSettings"]["sockopt"]["dialerProxy"],
            "pool-raw"
        );

        source["outbounds"][1]["proxySettings"]["transportLayer"] = json!(true);
        source["outbounds"][1]["streamSettings"]["sockopt"]["dialerProxy"] = json!("pool-ws");
        assert!(
            build_xray_config(&template(source), "proxy", "ipv4", None, &[], None, None)
                .err()
                .unwrap()
                .contains("conflicts with sockopt.dialerProxy")
        );
    }
    #[cfg(target_os = "windows")]
    fn core_test(runtime: &Value) -> Result<(), String> {
        let core =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../resources/core/windows/xray.exe");
        validate_core_sidecar_path(&core, "xray.exe")?;
        let projection = config_preflight_projection(runtime)?;
        assert!(projection["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .all(|v| v["protocol"] != "tun"));
        let mut command = Command::new(&core);
        command
            .current_dir(core.parent().unwrap())
            .env_remove("XRAY_LOCATION_CONFDIR")
            .args(["run", "-test", "-config", "stdin:"])
            .stdin(Stdio::piped());
        run_command_with_timeout_and_input(
            command,
            Duration::from_secs(8),
            "synthetic config only",
            Some(serde_json::to_vec(&projection).unwrap()),
        )
        .map(|_| ())
    }
    #[cfg(target_os = "windows")]
    fn compile_without_starting(runtime: &Value) -> Result<Value, String> {
        let core =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../resources/core/windows/xray.exe");
        validate_core_sidecar_path(&core, "xray.exe")?;
        let mut command = Command::new(&core);
        // Xray's convert command only loads/serializes config; it never calls
        // core.New or Start, even when the compiled graph includes a TUN inbound.
        command
            .current_dir(core.parent().unwrap())
            .env_remove("XRAY_LOCATION_CONFDIR")
            .args(["convert", "pb", "-debug", "-type", "stdin:"])
            .stdin(Stdio::piped());
        let output = run_command_with_timeout_and_input(
            command,
            Duration::from_secs(8),
            "synthetic compile only",
            Some(serde_json::to_vec(runtime).unwrap()),
        )?;
        let offset = output
            .find("\n{")
            .map(|i| i + 1)
            .or_else(|| output.starts_with('{').then_some(0))
            .ok_or("missing compiled JSON")?;
        serde_json::from_str(&output[offset..]).map_err(|_| "invalid compiled JSON".into())
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn pinned_core_compiles_masks_and_reality_without_starting_tun_or_network() {
        let _fixture = HELPER_TEST_LOCK.lock().unwrap();
        for chain in [None, Some("modern"), Some("legacy")] {
            let mut source = fixture();
            if let Some(chain) = chain {
                if chain == "legacy" {
                    source["outbounds"][1]["proxySettings"] =
                        json!({"tag":"pool-raw", "transportLayer":true});
                } else {
                    source["outbounds"][1]["streamSettings"]["sockopt"] =
                        json!({"dialerProxy":"pool-raw"});
                }
                let reality = source["outbounds"][0]["streamSettings"]["realitySettings"]
                    .as_object_mut()
                    .unwrap();
                let key = reality.remove("publicKey").unwrap();
                reality.insert("password".into(), key);
            }
            for policy in ["proxy", "all", "selected", "exclude"] {
                let mode = if policy == "proxy" { "proxy" } else { "tun" };
                let entries = [SplitTunnelEntryPayload {
                    kind: "app".into(),
                    value: "synthetic.exe".into(),
                    enabled: true,
                    policy: None,
                }];
                let plan = (mode == "tun")
                    .then(|| build_split_tunnel_rule_plan_for_mode(&entries, policy).unwrap());
                let (mut runtime, _, _) = build_xray_config_with_plan(
                    &template(source.clone()),
                    mode,
                    "ipv4",
                    None,
                    plan,
                    None,
                    None,
                )
                .unwrap();
                if mode == "tun" {
                    bind_tun_outbounds(&mut runtime, "Synthetic Ethernet").unwrap();
                    let settings = &runtime["inbounds"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .find(|v| v["protocol"] == "tun")
                        .unwrap()["settings"];
                    assert_eq!(settings["autoSystemRoutingTable"], json!([]));
                    assert!(settings.get("autoSystemWfpBlockLeak").is_none());
                }
                let compiled = compile_without_starting(&runtime).unwrap();
                if mode == "tun" {
                    let tun = compiled["inbound"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|inbound| &inbound["proxySettings"])
                        .find(|settings| settings["_TypedMessage_"] == "xray.proxy.tun.Config")
                        .unwrap();
                    assert_eq!(tun["gateway"], json!([TUN_GATEWAY_IPV4, TUN_GATEWAY_IPV6]));
                    assert_eq!(tun["MTU"], TUN_MTU);
                    if policy == "selected" {
                        assert!(tun.get("DNS").is_none());
                    } else {
                        assert_eq!(tun["DNS"], json!(TUN_DNS));
                    }
                    assert!(tun.get("autoSystemRoutingTable").is_none());
                }
                if chain.is_some() {
                    assert_eq!(
                        runtime["outbounds"][1]["streamSettings"]["sockopt"]["dialerProxy"],
                        "pool-raw"
                    );
                }
                let primary = compiled["outbound"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|v| v["tag"] == "pool-raw")
                    .unwrap();
                let stream = &primary["senderSettings"]["streamSettings"];
                let tcp = &stream["tcpmasks"];
                assert_eq!(tcp[0]["lengthsMin"], json!([3, 12, 50]));
                assert_eq!(tcp[0]["lengthsMax"], json!([5, 17, 100]));
                assert_eq!(tcp[0]["delaysMin"], json!([0, 2, 4]));
                assert_eq!(tcp[0]["delaysMax"], json!([0, 3, 6]));
                assert_eq!(tcp[0]["packetsTo"], 1);
                assert_eq!(tcp[0]["maxSplitMin"], 3);
                assert_eq!(tcp[0]["maxSplitMax"], 3);
                assert_eq!(tcp[1]["packetsFrom"], 2);
                assert_eq!(tcp[1]["packetsTo"], 5);
                assert_eq!(tcp[1]["lengthsMin"], json!([0, 64]));
                assert_eq!(stream["udpmasks"][0]["password"], "synthetic-udp");
                assert_eq!(stream["quicParams"]["congestion"], "bbr");
                assert_eq!(stream["quicParams"]["maxIdleTimeout"], 45);
                assert_eq!(
                    stream["securitySettings"][0]["spiderX"],
                    "/synthetic%20path?first=a%26b&second=x%3Dy"
                );
                assert_eq!(
                    stream["securitySettings"][0]["publicKey"],
                    json!(vec![0; 32])
                );
                assert_eq!(core_test(&runtime), Ok(()));
            }
        }
        let mut source = fixture();
        source["outbounds"][0]["streamSettings"]["finalmask"]["udp"][0]["type"] =
            json!("unsupported-synthetic-mask");
        let (runtime, _, _) =
            build_xray_config(&template(source), "proxy", "ipv4", None, &[], None, None).unwrap();
        assert!(compile_without_starting(&runtime).is_err());
    }

    #[cfg(target_os = "windows")]
    #[test]
    #[ignore = "CI-only synthetic loopback transfer; no host runtime"]
    fn windows_bundled_xray_cascade_stats() {
        use std::net::{Ipv4Addr, TcpListener, TcpStream};

        fn socks_connect(stream: &mut TcpStream, expected_port: u16) {
            let mut greeting = [0; 2];
            stream.read_exact(&mut greeting).unwrap();
            assert_eq!(greeting[0], 5);
            let mut methods = vec![0; usize::from(greeting[1])];
            stream.read_exact(&mut methods).unwrap();
            assert!(methods.contains(&0));
            stream.write_all(&[5, 0]).unwrap();
            let mut connect = [0; 10];
            stream.read_exact(&mut connect).unwrap();
            assert_eq!(connect[..8], [5, 1, 0, 1, 127, 0, 0, 1]);
            assert_eq!(u16::from_be_bytes([connect[8], connect[9]]), expected_port);
            stream.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).unwrap();
        }

        assert_eq!(std::env::var("GITHUB_ACTIONS").as_deref(), Ok("true"));
        let bind = || TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = |socket: &TcpListener| socket.local_addr().unwrap().port();
        let entry = bind();
        entry.set_nonblocking(true).unwrap();
        let exit = bind(); // Intentionally unserved: bypassing the entry cannot succeed.
        let target = bind();
        let (entry_port, exit_port, target_port) = (port(&entry), port(&exit), port(&target));
        let source = json!({
            "outbounds": [
                {"tag":"provider-deny","protocol":"blackhole"},
                {"tag":"exit","protocol":"socks","settings":{"servers":[{"address":"127.0.0.1","port":exit_port}]},
                 "proxySettings":{"tag":"entry","transportLayer":true}},
                {"tag":"entry","protocol":"socks","settings":{"servers":[{"address":"127.0.0.1","port":entry_port}]}}
            ],
            "routing": {
                "balancers":[{"tag":"synthetic-auto","selector":["exit"],"strategy":{"type":"random"}}],
                "rules":[{"type":"field","protocol":["http"],"balancerTag":"synthetic-auto"}]
            },
            "policy":{"system":{"statsInboundUplink":false,"statsInboundDownlink":false}}
        });
        validate_full_config_graph(&source).unwrap();
        let mut input = template(source.clone());
        input.profile_kind = Some("auto".into());
        input.primary_outbound_tag = Some("exit".into());
        let (mut runtime, _, _) =
            build_xray_config(&input, "proxy", "ipv4", None, &[], None, None).unwrap();
        let tags = client_traffic_inbound_tags(&runtime).unwrap();
        assert_ne!(tags, ["http-in", "socks-in"]);
        let reservations = [bind(), bind(), bind()];
        let ports = reservations.each_ref().map(port);
        for (inbound, port) in runtime["inbounds"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .zip(ports)
        {
            inbound["port"] = json!(port);
        }
        let core =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../resources/core/windows/xray.exe");
        let integrity = prepare_core_launch(&core, None).unwrap();
        let mut cmd = Command::new(&integrity.core);
        cmd.args(["run", "-config", "stdin:"])
            .current_dir(integrity.core.parent().unwrap())
            .env_remove("XRAY_LOCATION_CONFDIR")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        hide_child_console(&mut cmd);
        drop(reservations);
        let mut child = OwnedXrayProcess::attach(cmd.spawn().unwrap()).unwrap();
        write_owned_stdin(&mut child, Some(serde_json::to_vec(&runtime).unwrap()))
            .unwrap()
            .unwrap()
            .recv_timeout(Duration::from_secs(3))
            .unwrap()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(8);
        while !crate::listener_owner::child_listeners_ready(&mut child, &ports).unwrap() {
            assert!(Instant::now() < deadline && child.try_wait().unwrap().is_none());
            std::thread::sleep(Duration::from_millis(30));
        }
        let port_for = |protocol: &str| {
            runtime["inbounds"]
                .as_array()
                .unwrap()
                .iter()
                .find(|v| v["protocol"] == protocol)
                .unwrap()["port"]
                .as_u64()
                .unwrap() as u16
        };
        let api = port_for("dokodemo-door");
        let mut totals = TrafficAccumulator::default();
        let session = totals.start_session().unwrap();
        let (received, sent) = query_client_stats(&integrity, api, &tags).unwrap();
        assert_eq!((received, sent), (0, 0));
        totals
            .record(session, "fixture".into(), received, sent)
            .unwrap();
        let server = std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(8);
            let mut stream = loop {
                match entry.accept() {
                    Ok((socket, _)) => break socket,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(Instant::now() < deadline, "entry was not used");
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    Err(error) => panic!("loopback accept: {error}"),
                }
            };
            stream.set_nonblocking(false).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            socks_connect(&mut stream, exit_port);
            socks_connect(&mut stream, target_port);
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                assert!(request.len() < 2048);
                let mut byte = [0];
                stream.read_exact(&mut byte).unwrap();
                request.push(byte[0]);
            }
            assert!(request.starts_with(b"GET /fixture "));
            stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\nConnection: close\r\n\r\nchain-success").unwrap();
        });
        let client = build_http_client(
            Some(&format!("http://127.0.0.1:{}", port_for("http"))),
            Duration::from_secs(8),
        )
        .unwrap();
        let response = client
            .get(format!("http://127.0.0.1:{target_port}/fixture"))
            .send()
            .unwrap();
        assert_eq!(response.text().unwrap(), "chain-success");
        server.join().unwrap();
        let (received, sent) = query_client_stats(&integrity, api, &tags).unwrap();
        assert!(received >= 13 && sent > 0);
        assert_eq!(
            totals
                .record(session, "fixture".into(), received, sent)
                .unwrap(),
            (received, sent)
        );
        assert!(
            query_client_stats(&integrity, api, &["http-in".into(), "socks-in".into()]).is_err()
        );
        assert!(terminate_child_with_timeout(&mut child, Duration::from_secs(3)).is_some());
        // Graph, including the old detour field and provider counter preference, was read-only.
        assert_eq!(input.full_config.as_ref(), Some(&source));
    }
    #[cfg(target_os = "windows")]
    #[test]
    #[ignore = "Owner-authorized encrypted profile only; never upload input or connect"]
    fn owner_encrypted_profile_runtime_compatibility() {
        let _fixture = HELPER_TEST_LOCK.lock().unwrap();
        let path =
            std::env::var_os("VKARMANI_TEST_PROFILE_DPAPI").expect("Encrypted input path required");
        let cipher = fs::read_to_string(path).expect("Encrypted input unavailable");
        let plain = decrypt_access_key(&cipher).expect("Same-user encrypted input required");
        let templates: Vec<RuntimeTemplate> = serde_json::from_str(&plain)
            .map_err(|_| "INVALID_TEMPLATE_INPUT")
            .unwrap();
        let mut passed = 0;
        for (index, input) in templates.iter().enumerate() {
            for mode in ["proxy", "tun"] {
                let (runtime, _, _) = build_xray_config(input, mode, "ipv4", None, &[], None, None)
                    .map_err(|_| "RUNTIME_ADAPTER_REJECTED")
                    .unwrap();
                assert!(
                    core_test(&runtime).is_ok(),
                    "profile index {index}, mode {mode}: configuration rejected"
                );
                passed += 1;
            }
        }
        println!("Private profile config-only checks passed: {passed}; actual connections NOT_RUN");
    }
}
