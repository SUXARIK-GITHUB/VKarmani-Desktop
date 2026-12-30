use super::*;

pub(crate) fn terminate_child_with_timeout(
    child: &mut Child,
    timeout: Duration,
) -> Option<std::process::ExitStatus> {
    if let Ok(Some(status)) = child.try_wait() {
        return Some(status);
    }
    // Child::kill uses the retained Windows process HANDLE. Never taskkill a
    // numeric PID after exit: Windows may already have reused that PID.
    let _ = child.kill();
    let started_at = Instant::now();

    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Some(status),
            Ok(None) => {
                if started_at.elapsed() >= timeout {
                    break;
                }
                std::thread::sleep(Duration::from_millis(35));
            }
            Err(_) => return None,
        }
    }

    let _ = child.kill();
    let forced_started_at = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Some(status),
            Ok(None) => {
                if forced_started_at.elapsed() >= Duration::from_secs(2) {
                    return None;
                }
                std::thread::sleep(Duration::from_millis(35));
            }
            Err(_) => return None,
        }
    }
}

pub(crate) struct PendingXray {
    child: Option<OwnedXrayProcess>,
    app: AppHandle,
    network_mode: String,
    tun_server_ips: Vec<String>,
}
impl PendingXray {
    pub(crate) fn new(
        child: OwnedXrayProcess,
        app: AppHandle,
        network_mode: String,
        tun_server_ips: Vec<String>,
    ) -> Self {
        Self {
            child: Some(child),
            app,
            network_mode,
            tun_server_ips,
        }
    }
    pub(crate) fn commit(mut self) -> OwnedXrayProcess {
        self.child.take().expect("pending child owned")
    }
}
impl std::ops::Deref for PendingXray {
    type Target = OwnedXrayProcess;
    fn deref(&self) -> &OwnedXrayProcess {
        self.child.as_ref().expect("pending child owned")
    }
}
impl std::ops::DerefMut for PendingXray {
    fn deref_mut(&mut self) -> &mut OwnedXrayProcess {
        self.child.as_mut().expect("pending child owned")
    }
}
impl Drop for PendingXray {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let state = self.app.state::<AppState>();
            let stopped =
                terminate_child_with_timeout(&mut child, Duration::from_secs(3)).is_some();
            // Keep KILL_ON_JOB_CLOSE. Retain the process handle for the subsequent exit read.
            child.release_integrity();
            let mut pending = PendingStartStop {
                child,
                stopped,
                routes_pending: self.network_mode == "tun",
                tun_server_ips: std::mem::take(&mut self.tun_server_ips),
            };
            if stopped {
                #[cfg(all(windows, feature = "tun-dns-trial"))]
                if let Err(error) = tun_dns_trial::release(&mut pending.child.dns_guard) {
                    let _ = append_runtime_event(&self.app, &error);
                }
                if let Err(error) = pending.restore_routes(&self.app) {
                    let _ = append_runtime_event(
                        &self.app,
                        &format!("ROUTE_CLEANUP_INCOMPLETE: {error}"),
                    );
                }
                // PreparedRuntimeConfig owns cleanup of the unpublished file.
            } else {
                let _ = append_runtime_event(
                    &self.app,
                    "PROCESS_STOP_UNCONFIRMED: pending Xray exit not observed",
                );
            }
            let proxy = restore_saved_proxy_state(&self.app, &state, "pending_start_failed");
            if let Err(error) = &proxy {
                let _ =
                    append_runtime_event(&self.app, &format!("PROXY_CLEANUP_INCOMPLETE: {error}"));
            }
            if stopped && !pending.routes_pending && proxy.is_ok() {
                clear_starting_runtime(&state, pending.child.id());
            } else {
                // Starts are serialized and must drain this slot before another launch.
                let mut slot = state
                    .pending_start_stop
                    .lock()
                    .unwrap_or_else(|error| error.into_inner());
                debug_assert!(slot.is_none());
                *slot = Some(pending);
            }
        }
    }
}

pub(crate) struct PendingStartStop {
    child: OwnedXrayProcess,
    stopped: bool,
    routes_pending: bool,
    tun_server_ips: Vec<String>,
}

fn retain_failed_tun_restart(
    state: &AppState,
    mut child: OwnedXrayProcess,
    config_hash: &str,
    tun_server_ips: &[String],
) {
    // Close the kill-on-close job, but keep the original process handle
    // until Disconnect obtains a positive exit observation.
    child.release_integrity();
    let mut slot = state
        .pending_start_stop
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let mut starting = state
        .starting_runtime
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    debug_assert!(slot.is_none() && starting.is_none());
    *starting = Some(StartingCore {
        pid: child.id(),
        config_hash: config_hash.to_owned(),
    });
    *slot = Some(PendingStartStop {
        child,
        stopped: false,
        routes_pending: true,
        tun_server_ips: tun_server_ips.to_vec(),
    });
}

impl PendingStartStop {
    fn confirm_exit(&mut self, state: &AppState) -> Result<(), String> {
        if state
            .runtime
            .lock()
            .map_err(|_| "NETWORK_RUNTIME_UNAVAILABLE")?
            .is_some()
            || state
                .starting_runtime
                .lock()
                .map_err(|_| "NETWORK_RUNTIME_UNAVAILABLE")?
                .as_ref()
                .map(|core| core.pid)
                != Some(self.child.id())
        {
            return Err("PROCESS_STOP_UNCONFIRMED: conflicting ownership".into());
        }
        if !self.stopped {
            if terminate_child_with_timeout(&mut self.child, Duration::from_secs(3)).is_none() {
                return Err("PROCESS_STOP_UNCONFIRMED: pending Xray".into());
            }
            self.stopped = true;
        }
        #[cfg(all(windows, feature = "tun-dns-trial"))]
        tun_dns_trial::release(&mut self.child.dns_guard)?;
        Ok(())
    }

    fn restore_routes(&mut self, app: &AppHandle) -> Result<(), String> {
        if self.routes_pending {
            cleanup_tun_routes_for_app(app, TUN_INTERFACE_NAME, &self.tun_server_ips)?;
            self.routes_pending = false;
        }
        Ok(())
    }
}

#[cfg(all(test, windows))]
mod pending_start_tests {
    use super::*;

    fn pending_process() -> PendingStartStop {
        let mut command =
            Command::new("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe");
        command.args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Start-Sleep -Seconds 20",
        ]);
        hide_child_console(&mut command);
        let child = OwnedXrayProcess::attach(command.spawn().unwrap()).unwrap();
        PendingStartStop {
            child,
            stopped: false,
            routes_pending: true,
            tun_server_ips: Vec::new(),
        }
    }

    #[cfg(feature = "tun-dns-trial")]
    #[test]
    fn trial_releases_dns_after_an_exact_exit_even_with_routes_pending() {
        let state = AppState::default();
        let mut pending = pending_process();
        pending.child.dns_guard = Some(tun_dns_trial::Guard::inert());
        assert!(pending.confirm_exit(&state).is_err());
        assert!(pending.child.dns_guard.is_some());
        *state.starting_runtime.lock().unwrap() = Some(StartingCore {
            pid: pending.child.id(),
            config_hash: String::new(),
        });
        pending.confirm_exit(&state).unwrap();
        assert!(pending.stopped && pending.routes_pending);
        assert!(pending.child.dns_guard.is_none());
    }

    #[cfg(feature = "tun-dns-trial")]
    #[test]
    fn trial_late_exit_releases_filters_without_consuming_recovery() {
        let mut pending = pending_process();
        pending.child.dns_guard = Some(tun_dns_trial::Guard::inert());
        release_exited_dns(&mut pending.child).unwrap();
        assert!(pending.child.dns_guard.is_some());
        // Closing the synthetic job is not itself an exit observation.
        pending.child.release_integrity();
        assert!(pending.child.dns_guard.is_some());
        assert!(terminate_child_with_timeout(&mut pending.child, Duration::from_secs(2)).is_some());
        release_exited_dns(&mut pending.child).unwrap();
        assert!(pending.child.dns_guard.is_none());
        assert!(pending.routes_pending);
    }

    #[test]
    fn retry_rejects_missing_or_foreign_marker_before_touching_child_or_routes() {
        let state = AppState::default();
        let mut pending = pending_process();
        let pid = pending.child.id();
        for marker in [None, Some(std::process::id())] {
            *state.starting_runtime.lock().unwrap() = marker.map(|pid| StartingCore {
                pid,
                config_hash: String::new(),
            });
            assert!(pending
                .confirm_exit(&state)
                .unwrap_err()
                .starts_with("PROCESS_STOP_UNCONFIRMED"));
            assert!(!pending.stopped && pending.routes_pending);
            assert!(pending.child.try_wait().unwrap().is_none());
        }
        *state.starting_runtime.lock().unwrap() = Some(StartingCore {
            pid,
            config_hash: String::new(),
        });
        pending.confirm_exit(&state).unwrap();
        assert!(pending.child.try_wait().unwrap().is_some());
        // Network repair is separate. A confirmed exit must not forget the pending route work.
        assert!(pending.stopped && pending.routes_pending);
        assert_eq!(
            state.starting_runtime.lock().unwrap().as_ref().unwrap().pid,
            pid
        );
        pending.confirm_exit(&state).unwrap();
    }

    #[test]
    fn p038_restart_timeout_retains_exact_child_and_pending_routes() {
        let state = AppState::default();
        let child = pending_process().child;
        let pid = child.id();
        retain_failed_tun_restart(&state, child, "replacement", &[]);
        let mut pending = state.pending_start_stop.lock().unwrap().take().unwrap();
        assert_eq!(pending.child.id(), pid);
        assert!(!pending.stopped && pending.routes_pending);
        pending.confirm_exit(&state).unwrap();
        assert!(pending.stopped && pending.routes_pending);
    }

    #[test]
    fn retry_observes_exit_on_the_original_handle_after_job_close() {
        let mut pending = pending_process();
        let state = AppState::default();
        *state.starting_runtime.lock().unwrap() = Some(StartingCore {
            pid: pending.child.id(),
            config_hash: String::new(),
        });
        pending.child.release_integrity();
        pending.confirm_exit(&state).unwrap();
        assert!(pending.stopped && pending.child.try_wait().unwrap().is_some());
    }
}

pub(crate) fn retry_pending_start(
    app: &AppHandle,
    state: &tauri::State<AppState>,
) -> Result<(), String> {
    let mut slot = state
        .pending_start_stop
        .lock()
        .map_err(|_| "PROCESS_STOP_UNCONFIRMED: pending state unavailable")?;
    if let Some(item) = slot.as_mut() {
        item.confirm_exit(state)?;
        item.restore_routes(app)?;
        restore_saved_proxy_state(app, state, "pending_start_retry")?;
        clear_starting_runtime(state, item.child.id());
        slot.take();
    }
    Ok(())
}

pub(crate) const MAX_XRAY_SELF_RESTARTS: u8 = 3;
pub(crate) const XRAY_SELF_RESTART_READY_TIMEOUT: Duration = Duration::from_secs(14);

pub(crate) fn spawn_xray_runtime_child(
    core_path: &Path,
    config_path: &Path,
    log_path: &Path,
    expected_config_hash: &str,
) -> Result<(OwnedXrayProcess, Vec<u8>), String> {
    // Validate the sink before starting a child. Pipe draining keeps disk and
    // capture memory bounded independently of Xray's internal file logger.
    append_bounded_log(log_path, "[XRAY] runtime start")?;

    let mut integrity = prepare_core_launch(core_path, Some((config_path, expected_config_hash)))?;
    let core_path = integrity.core.as_path();
    let input = integrity
        .stdin_config
        .take()
        .ok_or("CONFIG_STDIN_MISSING")?;
    let core_working_dir = core_path.parent().ok_or_else(|| {
        "Не удалось определить рабочую папку Xray-core для запуска runtime.".to_string()
    })?;

    let mut command = Command::new(core_path);
    command
        .current_dir(core_working_dir)
        .env("XRAY_LOCATION_ASSET", core_working_dir)
        .env("XRAY_LOCATION_CONFIG", core_working_dir)
        .args(["run", "-config", "stdin:"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    hide_child_console(&mut command);

    let mut child = command
        .spawn()
        .map_err(|error| format_xray_spawn_error(&error, core_path))?;
    let stdout = child.stdout.take().ok_or("STDOUT_PIPE_MISSING")?;
    let stderr = child.stderr.take().ok_or("STDERR_PIPE_MISSING")?;
    let owned = OwnedXrayProcess::attach(child)?.with_integrity(integrity);
    drain_runtime_log(stdout, log_path.to_path_buf());
    drain_runtime_log(stderr, log_path.to_path_buf());
    Ok((owned, input))
}

// Both launch paths must have registered their rollback owner before stdin
// can activate the core. On a timeout the child and DNS guard stay together.
pub(crate) fn send_runtime_config(
    owned: &mut OwnedXrayProcess,
    input: Vec<u8>,
) -> Result<(), String> {
    if let Some(result) = write_owned_stdin(owned, Some(input))? {
        result
            .recv_timeout(Duration::from_secs(5))
            .map_err(|_| "CONFIG_STDIN_DEADLINE")??;
    }
    Ok(())
}

fn controlled_restart_delay(attempt: u8) -> Duration {
    match attempt {
        0 | 1 => Duration::from_millis(450),
        2 => Duration::from_millis(900),
        _ => Duration::from_millis(1500),
    }
}

pub(crate) fn acquire_operation_lock<'a>(
    state: &'a tauri::State<AppState>,
    timeout: Duration,
    context: &str,
) -> Result<OperationLease<'a>, String> {
    begin_runtime_operation(state, timeout, context, Duration::from_secs(45))
}

pub(crate) fn remember_starting_runtime(state: &tauri::State<AppState>, starting: StartingCore) {
    if let Ok(mut guard) = state.starting_runtime.lock() {
        *guard = Some(starting);
    }
}

pub(crate) fn clear_starting_runtime(state: &tauri::State<AppState>, pid: u32) {
    if let Ok(mut guard) = state.starting_runtime.lock() {
        if guard.as_ref().map(|item| item.pid) == Some(pid) {
            *guard = None;
        }
    }
}

pub(crate) fn stop_starting_runtime(
    app: &AppHandle,
    state: &tauri::State<AppState>,
    reason: &str,
) -> bool {
    let _ = (app, reason);
    // PendingXray cancels its retained child handle; never terminate a numeric PID.
    state
        .starting_runtime
        .lock()
        .map(|mut s| s.take().is_some())
        .unwrap_or(false)
}

pub(crate) fn stop_managed_or_starting_runtime(
    app: &AppHandle,
    state: &tauri::State<AppState>,
    restore_proxy: bool,
    reason: &str,
) -> Result<(), String> {
    retry_pending_start(app, state)?;
    let stopped_starting = stop_starting_runtime(app, state, reason);
    stop_existing_runtime(app, state, restore_proxy)?;

    if stopped_starting && restore_proxy {
        let _ = restore_saved_proxy_state(app, state, reason);
    }

    Ok(())
}

pub(crate) fn stop_existing_runtime(
    app: &AppHandle,
    state: &tauri::State<AppState>,
    restore_proxy: bool,
) -> Result<(), String> {
    let mut cleanup_errors = Vec::new();
    let runtime_to_stop = {
        let mut runtime_guard = state
            .runtime
            .lock()
            .map_err(|_| "Не удалось получить доступ к runtime состоянию.".to_string())?;
        runtime_guard.take()
    };

    if let Some(mut runtime) = runtime_to_stop {
        let shutdown_timeout = if restore_proxy {
            Duration::from_secs(3)
        } else {
            Duration::from_millis(1200)
        };
        let _ = append_runtime_event(
            app,
            if restore_proxy {
                "Останавливаем предыдущий Xray runtime."
            } else {
                "Быстро останавливаем предыдущий Xray runtime для мягкого переключения сервера."
            },
        );
        let status = terminate_child_with_timeout(&mut runtime.child, shutdown_timeout);
        if status.is_none() {
            if let Ok(mut guard) = state.runtime.lock() {
                *guard = Some(runtime);
            }
            return Err("PROCESS_STOP_UNCONFIRMED: child termination was not confirmed.".into());
        }

        #[cfg(all(windows, feature = "tun-dns-trial"))]
        if let Err(error) = tun_dns_trial::release(&mut runtime.child.dns_guard) {
            cleanup_errors.push(error);
        }

        if runtime.network_mode == "tun" {
            if let Err(error) = cleanup_tun_routes_for_app(
                app,
                runtime
                    .tun_interface_name
                    .as_deref()
                    .unwrap_or(TUN_INTERFACE_NAME),
                &runtime.tun_server_ips,
            ) {
                cleanup_errors.push(error);
            }
        }

        // A failed cleanup cannot continue the reconnect. The old child is
        // confirmed stopped here, so its proxy journal must be restored too.
        if restore_proxy || !cleanup_errors.is_empty() {
            if let Err(error) = restore_saved_proxy_state(app, state, "runtime_stop") {
                cleanup_errors.push(error);
            }
        } else {
            let _ = append_runtime_event(app, "Proxy backup сохранён: при мягком переподключении системный proxy не сбрасываем между старым и новым Xray.");
        }
        runtime.child.release_integrity();
        let _ = fs::remove_file(Path::new(&runtime.config_path));

        if let Some(code) = status.and_then(|item| item.code()) {
            if let Ok(mut exit_guard) = state.last_exit_code.lock() {
                *exit_guard = Some(code);
            }
        }
    }

    if let Ok(mut guard) = state.connected.lock() {
        *guard = false;
    }

    if let Ok(mut guard) = state.active_server_label.lock() {
        *guard = None;
    }

    if cleanup_errors.is_empty() {
        Ok(())
    } else {
        Err(format!("CLEANUP_INCOMPLETE: {}", cleanup_errors.join("; ")))
    }
}

pub(crate) fn stop_runtime_orphans_for_app(
    app: &AppHandle,
    _state: &tauri::State<AppState>,
    reason: &str,
) -> bool {
    // Legacy processes have no retained ownership handle. Never infer it from a path.
    let busy_ports = runtime_busy_ports();
    if !busy_ports.is_empty() {
        let _ = append_runtime_event(
            app,
            &format!(
                "Unowned runtime ports occupied ({reason}): {}. No process terminated.",
                format_busy_runtime_ports(&busy_ports)
            ),
        );
    }
    false
}

pub(crate) fn cleanup_application(app: &AppHandle, reason: &str) {
    let _ = append_runtime_event(app, &format!("Запущен cleanup приложения: {reason}."));
    if let Err(error) = request_disconnect_blocking(app.clone()) {
        let _ = append_runtime_event(app, &format!("Cleanup не подтверждён ({reason}): {error}"));
    }
    refresh_tray_menu(app);
}

pub(crate) fn normalize_socket_host(host: &str) -> String {
    host.trim().trim_matches('[').trim_matches(']').to_string()
}

pub(crate) fn resolve_socket_addresses(
    host: &str,
    port: u16,
) -> Result<Vec<std::net::SocketAddr>, String> {
    resolve_with_ping_permit(host, port, None)
}

pub(crate) fn resolve_with_ping_permit(
    host: &str,
    port: u16,
    permit: Option<std::sync::Arc<PingPermit>>,
) -> Result<Vec<std::net::SocketAddr>, String> {
    let normalized = normalize_socket_host(host);
    if normalized.is_empty() || normalized.len() > 253 || normalized.contains('\0') || port == 0 {
        return Err("Invalid socket endpoint".into());
    }
    if let Ok(ip) = normalized.parse::<IpAddr>() {
        return Ok(vec![std::net::SocketAddr::new(ip, port)]);
    }
    static WORKERS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    if WORKERS
        .fetch_update(
            std::sync::atomic::Ordering::AcqRel,
            std::sync::atomic::Ordering::Acquire,
            |n| (n < 4).then_some(n + 1),
        )
        .is_err()
    {
        return Err("DNS_BUSY: bounded resolver workers exhausted".into());
    }
    let (sender, receiver) = std::sync::mpsc::sync_channel(1);
    std::thread::spawn(move || {
        struct Worker;
        impl Drop for Worker {
            fn drop(&mut self) {
                WORKERS.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
            }
        }
        // A caller timeout cannot stop the resolver or release its ping slot.
        let _permit = permit;
        let _worker = Worker;
        let result = (normalized.as_str(), port)
            .to_socket_addrs()
            .map(|items| items.take(65).collect::<Vec<_>>())
            .map_err(|_| "DNS_RESOLUTION_FAILED: system resolver failed".to_string());
        let _ = sender.send(result);
    });
    let mut addresses = receiver
        .recv_timeout(Duration::from_secs(3))
        .map_err(|_| "DNS_TIMEOUT: resolution deadline".to_string())??;
    if addresses.is_empty() || addresses.len() > 64 {
        return Err("Invalid DNS result size".into());
    }
    addresses.sort_by_key(|address| if address.is_ipv4() { 0 } else { 1 });
    addresses.dedup();
    Ok(addresses)
}

pub(crate) fn tcp_port_open(host: &str, port: u16, timeout_ms: u64) -> bool {
    let timeout = Duration::from_millis(timeout_ms);

    resolve_socket_addresses(host, port)
        .map(|addresses| {
            addresses
                .iter()
                .any(|socket| TcpStream::connect_timeout(socket, timeout).is_ok())
        })
        .unwrap_or(false)
}

pub(crate) fn runtime_busy_ports() -> Vec<u16> {
    let mut busy_ports = Vec::new();

    if tcp_port_open("127.0.0.1", SOCKS_PORT, 350) {
        busy_ports.push(SOCKS_PORT);
    }

    if tcp_port_open("127.0.0.1", HTTP_PORT, 350) {
        busy_ports.push(HTTP_PORT);
    }

    if tcp_port_open("127.0.0.1", XRAY_API_PORT, 350) {
        busy_ports.push(XRAY_API_PORT);
    }

    busy_ports
}

pub(crate) fn format_busy_runtime_ports(busy_ports: &[u16]) -> String {
    busy_ports
        .iter()
        .map(|port| format!("127.0.0.1:{port}"))
        .collect::<Vec<_>>()
        .join(", ")
}

pub(crate) fn ensure_runtime_ports_available() -> Result<(), String> {
    let busy_ports = runtime_busy_ports();

    if busy_ports.is_empty() {
        return Ok(());
    }

    Err(format!(
        "Локальные порты VKarmani уже заняты: {}. Закройте другой VPN/proxy-клиент или перезапустите VKarmani.",
        format_busy_runtime_ports(&busy_ports)
    ))
}

pub(crate) fn wait_for_runtime_ports_release(timeout: Duration) -> Result<(), String> {
    let started_at = Instant::now();
    loop {
        let busy_ports = runtime_busy_ports();
        if busy_ports.is_empty() {
            return Ok(());
        }

        if started_at.elapsed() >= timeout {
            return Err(format!(
                "После остановки Xray локальные порты не освободились за {} секунд: {}. Старый процесс мог зависнуть, перезапустите VKarmani или завершите xray.exe в диспетчере задач.",
                timeout.as_secs(),
                format_busy_runtime_ports(&busy_ports)
            ));
        }

        std::thread::sleep(Duration::from_millis(120));
    }
}

#[cfg(target_os = "windows")]
pub(crate) const POWERSHELL_COMMAND_TIMEOUT: Duration = Duration::from_secs(12);

#[cfg(target_os = "windows")]
pub(crate) fn run_powershell_command(command: Command, context: &str) -> Result<String, String> {
    run_command_with_timeout(command, POWERSHELL_COMMAND_TIMEOUT, context)
}

#[cfg(target_os = "windows")]
pub(crate) fn run_powershell(script: &str) -> Result<String, String> {
    let mut command = Command::new(system_program("powershell")?);
    let utf8_script = format!("[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false); $OutputEncoding = [Console]::OutputEncoding; {script}");
    command.args(["-NoProfile", "-NonInteractive", "-Command", &utf8_script]);
    run_powershell_command(command, "script")
}

pub(crate) fn current_proxy_snapshot() -> Result<ProxyStatus, String> {
    read_wininet_settings().map(|settings| settings.status())
}

#[cfg(test)]
pub(crate) fn proxy_status_from_registry_json(
    raw: &str,
    method: &str,
) -> Result<ProxyStatus, String> {
    let value: Value =
        serde_json::from_str(raw).map_err(|_| "Некорректный legacy proxy snapshot".to_string())?;
    let text = |key| {
        value
            .get(key)
            .and_then(Value::as_str)
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
    };
    Ok(ProxyStatus {
        enabled: value
            .get("enabled")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        server: text("server"),
        bypass: text("bypass"),
        method: method.into(),
        scope: "current-user".into(),
        checked_at: unix_now_string(),
        auto_config_url: None,
        auto_detect: false,
    })
}

pub(crate) fn proxy_snapshot_points_to_runtime(snapshot: &ProxyStatus) -> bool {
    snapshot.enabled
        && snapshot.server.as_deref()
            == Some(format!("http=127.0.0.1:{HTTP_PORT};https=127.0.0.1:{HTTP_PORT}").as_str())
}

pub(crate) fn restore_saved_proxy_state(
    app: &AppHandle,
    _state: &tauri::State<AppState>,
    reason: &str,
) -> Result<Option<ProxyStatus>, String> {
    let restored = restore_owned_windows_proxy(app)?;
    if restored.is_some() {
        let _ = append_runtime_event(
            app,
            &format!("Owned Windows proxy/PAC/bypass/autodetect restored ({reason})."),
        );
    }
    Ok(restored)
}

pub(crate) fn recover_orphaned_system_proxy(
    app: &AppHandle,
    state: &tauri::State<AppState>,
    reason: &str,
) -> Result<Option<ProxyStatus>, String> {
    // Only a durable ownership journal authorizes recovery. Legacy endpoint
    // heuristics/old incomplete plaintext snapshots cannot prove ownership.
    restore_saved_proxy_state(app, state, reason)
}

#[cfg(target_os = "windows")]
pub(crate) fn is_process_elevated() -> Result<bool, String> {
    use windows_sys::Win32::{Foundation::CloseHandle, Security::*, System::Threading::*};
    let mut token = null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err("TOKEN_QUERY_FAILED".into());
    }
    let mut elevation: TOKEN_ELEVATION = unsafe { std::mem::zeroed() };
    let mut size = 0;
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            (&mut elevation as *mut TOKEN_ELEVATION).cast(),
            std::mem::size_of_val(&elevation) as u32,
            &mut size,
        )
    };
    unsafe {
        CloseHandle(token);
    }
    if ok == 0 {
        return Err("TOKEN_ELEVATION_FAILED".into());
    }
    Ok(elevation.TokenIsElevated != 0)
}
#[cfg(not(target_os = "windows"))]
pub(crate) fn is_process_elevated() -> Result<bool, String> {
    Ok(false)
}

#[cfg(target_os = "windows")]
pub(crate) fn ps_quote(value: &str) -> String {
    value.replace('\'', "''")
}

pub(crate) fn runtime_listeners_ready(child: &mut Child) -> Result<bool, String> {
    crate::listener_owner::child_listeners_ready(child, &[HTTP_PORT, SOCKS_PORT, XRAY_API_PORT])
}

fn wait_for_restarted_xray_ready(
    app: &AppHandle,
    state: &tauri::State<AppState>,
    child: &mut Child,
    log_path: &Path,
    timeout: Duration,
) -> Result<(), String> {
    let started_at = Instant::now();

    loop {
        check_current_operation(state)?;
        if let Some(status) = child.try_wait().map_err(|error| {
            format!("Не удалось проверить статус перезапущенного Xray-core: {error}")
        })? {
            let code = status.code();
            if let Ok(mut exit_guard) = state.last_exit_code.lock() {
                *exit_guard = code;
            }

            let log_excerpt = read_runtime_log_excerpt(log_path, 8).join(" | ");
            return Err(if log_excerpt.is_empty() {
                format!(
                    "Xray завершился сразу после автоматического перезапуска. Exit code: {:?}.",
                    code
                )
            } else {
                format!(
                    "Xray завершился сразу после автоматического перезапуска. Exit code: {:?}. Последние строки xray-runtime.log: {}",
                    code,
                    log_excerpt
                )
            });
        }

        if runtime_listeners_ready(child)? {
            let _ = append_runtime_event(
                app,
                "Автоматически перезапущенный Xray снова владеет всеми локальными listener.",
            );
            return Ok(());
        }

        if started_at.elapsed() >= timeout {
            let log_excerpt = read_runtime_log_excerpt(log_path, 8).join(" | ");
            let details = if log_excerpt.is_empty() {
                "Лог Xray пока пуст.".to_string()
            } else {
                format!("Последние строки xray-runtime.log: {log_excerpt}")
            };
            let binds = crate::listener_owner::describe_listener_binds(
                child.id(),
                &[HTTP_PORT, SOCKS_PORT, XRAY_API_PORT],
            );
            return Err(format!(
                "Xray был перезапущен, но локальные порты не стали готовы за {} секунд. {binds}. {details}",
                timeout.as_secs()
            ));
        }

        std::thread::sleep(Duration::from_millis(110));
    }
}

struct PreparedNetworkConfig {
    path: PathBuf,
    hash: String,
    binding: DefaultRouteSnapshot,
    committed: bool,
    _parents: Vec<File>,
}
impl Drop for PreparedNetworkConfig {
    fn drop(&mut self) {
        if !self.committed {
            let _ = fs::remove_file(&self.path);
        }
    }
}
pub(crate) fn current_physical_binding() -> Result<DefaultRouteSnapshot, String> {
    #[cfg(target_os = "windows")]
    {
        default_route_snapshot()
    }
    #[cfg(not(target_os = "windows"))]
    {
        Err("WINDOWS_NETWORK_REQUIRED".into())
    }
}
fn prepare_network_config(
    runtime: &ManagedCore,
    fresh: DefaultRouteSnapshot,
) -> Result<PreparedNetworkConfig, String> {
    let prior = runtime
        .physical_binding
        .as_ref()
        .ok_or("NETWORK_PRIOR_BINDING_UNKNOWN")?;
    let original =
        read_verified_runtime_config(Path::new(&runtime.config_path), &runtime.config_hash)?;
    let config = rebind_tun_config(&original, prior, &fresh)?;
    validate_full_config_graph(&config)?;
    let bytes = serde_json::to_vec(&config).map_err(|_| "NETWORK_CONFIG_SERIALIZE")?;
    let path = Path::new(&runtime.config_path)
        .parent()
        .ok_or("NETWORK_CONFIG_PARENT")?
        .join(format!(
            "xray-config-{}-{}.json",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
    let parents = lock_runtime_parent_paths(&path)?;
    write_new_runtime_config(&path, &bytes)?;
    let prepared = PreparedNetworkConfig {
        path,
        hash: sha256_hex_bytes(&bytes),
        binding: fresh,
        committed: false,
        _parents: parents,
    };
    // Xray constructs/starts its TUN adapter inside core.New even for -test.
    // Check provider transports without constructing another live TUN. The
    // Full config is compiled without creating an adapter.
    let projection = config_preflight_projection(&config)?;
    let projection_bytes =
        serde_json::to_vec(&projection).map_err(|_| "NETWORK_CONFIG_SERIALIZE")?;
    let projection_path = prepared.path.with_extension("preflight.json");
    let projection_parents = lock_runtime_parent_paths(&projection_path)?;
    write_new_runtime_config(&projection_path, &projection_bytes)?;
    let projection_guard = PreparedNetworkConfig {
        path: projection_path,
        hash: sha256_hex_bytes(&projection_bytes),
        binding: prepared.binding.clone(),
        committed: false,
        _parents: projection_parents,
    };
    validate_xray_config_with_core(
        Path::new(&runtime.core_path),
        &projection_guard.path,
        &projection_guard.hash,
    )?;
    Ok(prepared)
}

#[cfg(all(test, target_os = "windows"))]
mod recovery_config_tests {
    use super::*;
    #[test]
    fn prepared_recovery_cleanup_pins_parent_and_preserves_other_files() {
        let dir =
            std::env::temp_dir().join(format!("vkarmani-recovery-config-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let foreign = dir.join("foreign.txt");
        fs::write(&foreign, b"preserve").unwrap();
        let path = dir.join("new-config.json");
        let parents = lock_runtime_parent_paths(&path).unwrap();
        write_new_runtime_config(&path, b"{}").unwrap();
        let prepared = PreparedNetworkConfig {
            path: path.clone(),
            hash: sha256_hex_bytes(b"{}"),
            binding: DefaultRouteSnapshot {
                interface_index: 12,
                interface_luid: 1212,
                interface_alias: "Ethernet".into(),
                source_ip: "192.0.2.12".into(),
                next_hop: "192.0.2.1".into(),
                dns_servers: vec![],
            },
            committed: false,
            _parents: parents,
        };
        assert!(fs::rename(&dir, dir.with_extension("replaced")).is_err());
        drop(prepared);
        assert!(!path.exists());
        assert_eq!(fs::read(&foreign).unwrap(), b"preserve");
        fs::remove_file(foreign).unwrap();
        fs::remove_dir(dir).unwrap();
    }
}
fn try_self_restart_xray_runtime(
    app: &AppHandle,
    state: &tauri::State<AppState>,
    mut runtime: ManagedCore,
    exit_code: Option<i32>,
    mut prepared_network: Option<PreparedNetworkConfig>,
) -> Result<(), Box<(ManagedCore, String)>> {
    if runtime.self_restart_count >= MAX_XRAY_SELF_RESTARTS {
        let restart_count = runtime.self_restart_count;
        return Err(Box::new((
            runtime,
            format!(
                "лимит автоматических перезапусков исчерпан: {}/{}",
                restart_count, MAX_XRAY_SELF_RESTARTS
            ),
        )));
    }

    // Crash recovery also re-evaluates physical state instead of reviving a
    // stale saved sendThrough/interface. Unknown physical egress fails closed.
    if runtime.network_mode == "tun" && prepared_network.is_none() {
        let fresh = match current_physical_binding() {
            Ok(value) => value,
            Err(error) => return Err(Box::new((runtime, error))),
        };
        if runtime
            .physical_binding
            .as_ref()
            .is_some_and(|active| same_tun_physical_binding(active, &fresh))
        {
            #[cfg(all(windows, feature = "tun-dns-trial"))]
            {
                runtime.physical_binding = Some(fresh);
            }
        } else {
            prepared_network = match prepare_network_config(&runtime, fresh) {
                Ok(value) => Some(value),
                Err(error) => return Err(Box::new((runtime, error))),
            };
        }
    }
    if let Some(prepared) = prepared_network.as_ref() {
        let old_path = runtime.config_path.clone();
        // Caller has confirmed old child termination before replacing config.
        runtime.child.release_integrity();
        runtime.config_path = prepared.path.to_string_lossy().into_owned();
        runtime.config_hash = prepared.hash.clone();
        runtime.physical_binding = Some(prepared.binding.clone());
        let _ = fs::remove_file(old_path);
    }

    let core_path = PathBuf::from(&runtime.core_path);
    let config_path = PathBuf::from(&runtime.config_path);
    let log_path = PathBuf::from(&runtime.log_path);

    if !core_path.exists() {
        return Err(Box::new((
            runtime,
            format!(
                "xray.exe не найден для автоматического перезапуска: {}",
                core_path.display()
            ),
        )));
    }
    if !config_path.exists() {
        return Err(Box::new((
            runtime,
            format!(
                "runtime config уже удалён, перезапуск невозможен: {}",
                config_path.display()
            ),
        )));
    }

    let attempt = runtime.self_restart_count.saturating_add(1);
    let delay = controlled_restart_delay(attempt);
    let _ = append_runtime_event(
        app,
        &format!(
            "Xray завершился во время активной сессии (exit={:?}). Выполняю контролируемый автоматический перезапуск {}/{} через {} мс без сброса пользовательского подключения.",
            exit_code,
            attempt,
            MAX_XRAY_SELF_RESTARTS,
            delay.as_millis()
        ),
    );
    std::thread::sleep(delay);

    if let Err(error) = check_current_operation(state) {
        return Err(Box::new((runtime, error)));
    }
    if state
        .stop_requested
        .load(std::sync::atomic::Ordering::Acquire)
    {
        return Err(Box::new((
            runtime,
            "OPERATION_CANCELLED: ожидается отключение.".into(),
        )));
    }
    // Retire the old journal before a replacement TUN can reuse the old index
    // with a new LUID. Only exact owned routes are eligible for cleanup.
    if runtime.network_mode == "tun" {
        if let Err(error) =
            cleanup_tun_routes_for_app(app, TUN_INTERFACE_NAME, &runtime.tun_server_ips)
        {
            return Err(Box::new((
                runtime,
                format!("NETWORK_RECOVERY_ROUTE_CLEANUP: {error}"),
            )));
        }
        if let Err(error) =
            compile_xray_tun_config_with_core(&core_path, &config_path, &runtime.config_hash)
        {
            return Err(Box::new((runtime, error)));
        }
    }

    let expected_adapter = if runtime.network_mode == "tun" {
        match prepare_owned_tun_adapter(app) {
            Ok(adapter) => adapter,
            Err(error) => return Err(Box::new((runtime, error))),
        }
    } else {
        None
    };
    if let Err(error) = check_current_operation(state) {
        return Err(Box::new((runtime, error)));
    }
    #[cfg(all(windows, feature = "tun-dns-trial"))]
    let dns_guard = match tun_dns_trial::arm(
        runtime.tun_interface_plan,
        runtime.physical_binding.as_ref(),
        runtime.child.dns_guard.take(),
    ) {
        Ok(guard) => guard,
        Err(error) => return Err(Box::new((runtime, error))),
    };
    #[cfg(all(windows, feature = "tun-dns-trial"))]
    if let Err(error) = check_current_operation(state) {
        return Err(Box::new((runtime, error)));
    }
    let (mut child, input) =
        match spawn_xray_runtime_child(&core_path, &config_path, &log_path, &runtime.config_hash) {
            Ok(child) => child,
            Err(error) => return Err(Box::new((runtime, error))),
        };

    #[cfg(all(windows, feature = "tun-dns-trial"))]
    {
        child.dns_guard = dns_guard;
    }
    let abort_restart = |mut replacement: OwnedXrayProcess| {
        if terminate_child_with_timeout(&mut replacement, Duration::from_secs(3)).is_none()
            && runtime.network_mode == "tun"
        {
            retain_failed_tun_restart(
                state,
                replacement,
                &runtime.config_hash,
                &runtime.tun_server_ips,
            );
            let _ = append_runtime_event(
                app,
                "PROCESS_STOP_UNCONFIRMED: TUN restart cleanup deferred",
            );
        }
    };
    if let Err(error) =
        check_current_operation(state).and_then(|_| send_runtime_config(&mut child, input))
    {
        abort_restart(child);
        return Err(Box::new((runtime, error)));
    }
    if let Err(error) = wait_for_restarted_xray_ready(
        app,
        state,
        &mut child,
        &log_path,
        XRAY_SELF_RESTART_READY_TIMEOUT,
    ) {
        abort_restart(child);
        return Err(Box::new((runtime, error)));
    }

    let tun_adapter = if runtime.network_mode == "tun" {
        let Some(interface) = runtime.tun_interface_plan else {
            abort_restart(child);
            return Err(Box::new((runtime, "TUN_INTERFACE_PLAN_MISSING".into())));
        };
        let tun_name = runtime
            .tun_interface_name
            .clone()
            .unwrap_or_else(|| TUN_INTERFACE_NAME.to_string());
        let adapter = match configure_tun_routes(
            app,
            &tun_name,
            interface,
            expected_adapter.as_ref(),
            &mut child,
        ) {
            Ok(adapter) => adapter,
            Err(error) => {
                abort_restart(child);
                return Err(Box::new((
                    runtime,
                    format!("Xray перезапущен, но TUN маршруты не восстановились: {error}"),
                )));
            }
        };
        std::thread::sleep(Duration::from_millis(250));
        if let Err(error) = confirm_tun_routes_ready(app, interface, &adapter) {
            abort_restart(child);
            return Err(Box::new((runtime, error)));
        }
        let _ = append_runtime_event(
            app,
            "TUN маршруты повторно применены после автоматического перезапуска Xray.",
        );
        Some(adapter)
    } else {
        None
    };

    if let Err(error) = check_current_operation(state) {
        abort_restart(child);
        return Err(Box::new((runtime, error)));
    }
    if runtime.network_mode == "tun" {
        let confirmed = current_physical_binding().and_then(|observed| {
            #[cfg(all(windows, feature = "tun-dns-trial"))]
            tun_dns_trial::confirm(
                child.dns_guard.as_ref(),
                runtime.tun_interface_plan,
                &observed,
            )?;
            confirm_tun_physical_binding(runtime.physical_binding.as_ref(), Ok(observed))
        });
        if let Err(error) = confirmed {
            abort_restart(child);
            return Err(Box::new((
                runtime,
                format!("NETWORK_CHANGED_DURING_RESTART: {error}"),
            )));
        }
    }
    // Routes/binding checks may outlive the first readiness snapshot. A dead
    // replacement must not be published as connected after that setup window.
    match runtime_listeners_ready(&mut child) {
        Ok(true) => {}
        result => {
            abort_restart(child);
            let error = result
                .err()
                .unwrap_or_else(|| "XRAY_RESTART_LISTENERS_LOST".into());
            return Err(Box::new((runtime, error)));
        }
    }
    if let Err(error) = check_current_operation(state) {
        abort_restart(child);
        return Err(Box::new((runtime, error)));
    }
    if let Some(adapter) = tun_adapter {
        if let Err(error) = record_owned_tun_adapter(app, adapter, &mut child)
            .and_then(|_| check_current_operation(state))
        {
            abort_restart(child);
            return Err(Box::new((runtime, error)));
        }
    }
    let Ok(mut runtime_guard) = state.runtime.lock() else {
        abort_restart(child);
        return Err(Box::new((runtime, "NETWORK_RUNTIME_PUBLISH_FAILED".into())));
    };
    runtime.child = child;
    runtime.started_at = unix_now_string();
    runtime.telemetry_epoch = next_telemetry_epoch();
    runtime.self_restart_count = attempt;
    runtime.last_self_restart_at = Some(unix_now_string());
    *runtime_guard = Some(runtime);
    drop(runtime_guard);
    if let Some(prepared) = prepared_network.as_mut() {
        prepared.committed = true;
    }
    if let Ok(mut connected_guard) = state.connected.lock() {
        *connected_guard = true;
    }
    if let Ok(mut exit_guard) = state.last_exit_code.lock() {
        *exit_guard = None;
    }

    let _ = append_runtime_event(
        app,
        &format!(
            "Xray успешно восстановлен автоматическим перезапуском {}/{}. Сессия оставлена активной.",
            attempt,
            MAX_XRAY_SELF_RESTARTS
        ),
    );
    refresh_tray_menu(app);
    Ok(())
}

fn finalize_unexpected_xray_exit(
    app: &AppHandle,
    state: &tauri::State<AppState>,
    mut runtime: ManagedCore,
    exit_code: Option<i32>,
    reason: &str,
) {
    if runtime.network_mode == "tun"
        && state
            .pending_start_stop
            .lock()
            .is_ok_and(|slot| slot.is_none())
    {
        if let Err(error) = cleanup_tun_routes_for_app(
            app,
            runtime
                .tun_interface_name
                .as_deref()
                .unwrap_or(TUN_INTERFACE_NAME),
            &runtime.tun_server_ips,
        ) {
            let _ = append_runtime_event(app, &format!("ROUTE_CLEANUP_INCOMPLETE: {error}"));
        }
    }
    runtime.child.release_integrity();
    let _ = fs::remove_file(Path::new(&runtime.config_path));

    if let Ok(mut exit_guard) = state.last_exit_code.lock() {
        *exit_guard = exit_code;
    }
    if let Ok(mut guard) = state.connected.lock() {
        *guard = false;
    }
    if let Ok(mut guard) = state.active_server_label.lock() {
        *guard = None;
    }

    let _ = append_runtime_event(
        app,
        &format!(
            "Xray-core завершился во время работы. Exit code: {:?}. Автовосстановление не выполнено: {}",
            exit_code,
            reason
        ),
    );
    if let Err(error) = restore_saved_proxy_state(app, state, "xray_exit") {
        let _ = append_runtime_event(app, &format!("PROXY_CLEANUP_INCOMPLETE: {error}"));
    }
    let _ = app.emit("vkarmani://native-disconnect", "stopped");
    refresh_tray_menu(app);
}

pub(crate) fn sync_runtime_liveness(app: &AppHandle, state: &tauri::State<AppState>) {
    if state
        .stop_requested
        .load(std::sync::atomic::Ordering::Acquire)
    {
        return;
    }
    // Runtime commands own the same serialization lock. A status poll must
    // never take a half-stopped child and resurrect it alongside disconnect.
    let Ok(serialization) = state.operation_lock.try_lock() else {
        return;
    };
    let mut exited_runtime: Option<(ManagedCore, Option<i32>)> = None;

    if let Ok(mut runtime_guard) = state.runtime.lock() {
        if let Some(runtime) = runtime_guard.as_mut() {
            match runtime.child.try_wait() {
                Ok(Some(status)) => {
                    exited_runtime = runtime_guard.take().map(|runtime| (runtime, status.code()));
                }
                Ok(None) => {
                    if runtime.self_restart_count > 0 {
                        let stable_for_secs = runtime
                            .last_self_restart_at
                            .as_deref()
                            .and_then(|value| value.parse::<u64>().ok())
                            .map(|last_restart| {
                                unix_timestamp_seconds().saturating_sub(last_restart)
                            })
                            .unwrap_or_default();
                        if stable_for_secs >= 900 {
                            runtime.self_restart_count = 0;
                            runtime.last_self_restart_at = None;
                            let _ = append_runtime_event(
                                app,
                                "Xray стабильно работает после автоперезапуска больше 15 минут; счётчик защитных перезапусков сброшен.",
                            );
                        }
                    }
                }
                Err(error) => {
                    let _ = append_runtime_event(
                        app,
                        &format!("Не удалось проверить состояние Xray-core: {error}"),
                    );
                }
            }
        }
    }

    let Some((runtime, exit_code)) = exited_runtime else {
        return;
    };

    let Ok(mut operation) =
        adopt_runtime_operation(state, serialization, "reconnect", Duration::from_secs(30))
    else {
        return;
    };

    match try_self_restart_xray_runtime(app, state, runtime, exit_code, None) {
        Ok(()) => {
            operation.commit();
        }
        Err(failure) => {
            let (runtime, error) = *failure;
            finalize_unexpected_xray_exit(app, state, runtime, exit_code, &error);
        }
    }
}

fn sync_physical_network(app: &AppHandle, state: &tauri::State<AppState>) {
    if state
        .stop_requested
        .load(std::sync::atomic::Ordering::Acquire)
    {
        return;
    }
    let Ok(serialization) = state.operation_lock.try_lock() else {
        return;
    };
    let (epoch, active, may_restart) = {
        let Ok(runtime) = state.runtime.lock() else {
            return;
        };
        let Some(runtime) = runtime.as_ref().filter(|runtime| {
            runtime.network_mode == "tun"
                && (runtime.self_restart_count < MAX_XRAY_SELF_RESTARTS
                    || (cfg!(all(windows, feature = "tun-dns-trial"))
                        && runtime.tun_interface_plan.is_some_and(|p| p.adapter_dns)))
        }) else {
            return;
        };
        let Some(active) = runtime.physical_binding.clone() else {
            return;
        };
        (
            runtime.telemetry_epoch,
            active,
            runtime.self_restart_count < MAX_XRAY_SELF_RESTARTS,
        )
    };
    let observed = current_physical_binding().ok();
    // The path can remain identical across DHCP DNS changes. Do not restart
    // healthy sockets or apply the ordinary physical recovery retry budget.
    #[cfg(all(windows, feature = "tun-dns-trial"))]
    if let Some(fresh) = observed
        .as_ref()
        .filter(|r| same_tun_physical_binding(&active, r) && active.dns_servers != r.dns_servers)
    {
        let result = {
            let Ok(mut slot) = state.runtime.lock() else {
                return;
            };
            let Some(rt) = slot.as_mut().filter(|r| r.telemetry_epoch == epoch) else {
                return;
            };
            let changed =
                tun_dns_trial::refresh(&mut rt.child.dns_guard, rt.tun_interface_plan, fresh);
            if changed.is_ok() {
                rt.physical_binding = Some(fresh.clone());
            }
            changed
        };
        if let Err(error) = result {
            let _ = append_runtime_event(app, &format!("TUN_DNS_POLICY_CHANGED: {error}"));
            if let Err(cause) = stop_existing_runtime(app, state, true) {
                let _ = append_runtime_event(app, &format!("TUN_DNS_RECOVERY: {cause}"));
            }
            if state.runtime.lock().is_ok_and(|s| s.is_none()) {
                let _ = app.emit("vkarmani://native-disconnect", "stopped");
                refresh_tray_menu(app);
            }
            return;
        }
    }
    if !may_restart {
        return;
    }

    #[cfg(target_os = "windows")]
    let tick = unsafe { windows_sys::Win32::System::SystemInformation::GetTickCount64() };
    #[cfg(not(target_os = "windows"))]
    let tick = 0;
    #[cfg(target_os = "windows")]
    let suspend_clock = suspend_elapsed_ms(tick);
    #[cfg(not(target_os = "windows"))]
    let suspend_clock = None;
    let should_recover = state
        .physical_recovery
        .lock()
        .map(|mut policy| {
            policy.record_suspend_clock(suspend_clock);
            policy.observe(tick, epoch, &active, observed.clone())
        })
        .unwrap_or(false);
    if !should_recover {
        return;
    }
    let Some(fresh) = observed else {
        return;
    };
    let Ok(mut operation) =
        adopt_runtime_operation(state, serialization, "reconnect", Duration::from_secs(45))
    else {
        return;
    };
    let prepared = {
        let Ok(runtime) = state.runtime.lock() else {
            return;
        };
        let Some(runtime) = runtime
            .as_ref()
            .filter(|runtime| runtime.telemetry_epoch == epoch)
        else {
            return;
        };
        prepare_network_config(runtime, fresh.clone())
    };
    let prepared = match prepared {
        Ok(value) => value,
        Err(error) => {
            let _ = append_runtime_event(
                app,
                &format!("NETWORK_RECOVERY_PREFLIGHT: {error}; active runtime retained."),
            );
            return;
        }
    };
    if operation.check().is_err()
        || confirm_tun_physical_binding(Some(&fresh), current_physical_binding()).is_err()
    {
        return;
    }
    let runtime_to_stop = {
        let Ok(mut guard) = state.runtime.lock() else {
            return;
        };
        if guard.as_ref().map(|runtime| runtime.telemetry_epoch) != Some(epoch) {
            return;
        }
        guard.take()
    };
    let Some(runtime) = runtime_to_stop else {
        return;
    };
    if operation.stage("stopping").is_err() {
        if let Ok(mut guard) = state.runtime.lock() {
            *guard = Some(runtime);
        }
        return;
    }
    let _=append_runtime_event(app,"NETWORK_RECOVERY: stable physical state/resume observed; restarting the exact owned TUN child with fresh interface/source/DNS observation.");
    match run_owned_recovery(
        runtime,
        |runtime| {
            terminate_child_with_timeout(&mut runtime.child, Duration::from_secs(3)).is_some()
        },
        |runtime| try_self_restart_xray_runtime(app, state, runtime, None, Some(prepared)),
    ) {
        OwnedRecoveryOutcome::Retained(runtime) => {
            if let Ok(mut guard) = state.runtime.lock() {
                *guard = Some(runtime);
            }
            let _=append_runtime_event(app,"NETWORK_RECOVERY_STOP_UNCONFIRMED: runtime retained; no replacement child or routes.");
        }
        OwnedRecoveryOutcome::Started => {
            operation.commit();
            let _ = app.emit("vkarmani://network-recovered", "tun");
        }
        OwnedRecoveryOutcome::Failed(failure) => {
            let (runtime, error) = *failure;
            finalize_unexpected_xray_exit(app, state, runtime, None, &error);
        }
    }
}

#[cfg(all(windows, feature = "tun-dns-trial"))]
fn release_exited_dns(child: &mut OwnedXrayProcess) -> Result<(), String> {
    if child.dns_guard.is_some() && matches!(child.try_wait(), Ok(Some(_))) {
        tun_dns_trial::release(&mut child.dns_guard)?;
    }
    Ok(())
}

// The normal liveness path must not resurrect a stopping child. Inspect only
// the retained handle and leave any pending route or journal recovery intact.
#[cfg(all(windows, feature = "tun-dns-trial"))]
fn reap_stopped_dns(app: &AppHandle, state: &AppState) {
    let Ok(_serialization) = state.operation_lock.try_lock() else {
        return;
    };
    let stopped = state
        .stop_requested
        .load(std::sync::atomic::Ordering::Acquire);
    let mut result = Ok(());
    if let Ok(mut slot) = state.pending_start_stop.try_lock() {
        if let Some(item) = slot.as_mut() {
            result = release_exited_dns(&mut item.child);
        }
    }
    if stopped {
        if let Ok(mut slot) = state.runtime.try_lock() {
            if let Some(item) = slot.as_mut() {
                result = result.and(release_exited_dns(&mut item.child));
            }
        }
    }
    if let Err(error) = result {
        let _ = append_runtime_event(app, &error);
    }
}

pub(crate) fn start_runtime_watchdog(app: AppHandle) {
    std::thread::spawn(move || {
        let mut last_orphan_sweep = Instant::now();
        let mut network_tick = 0u8;
        loop {
            std::thread::sleep(Duration::from_secs(2));
            let state = app.state::<AppState>();
            #[cfg(all(windows, feature = "tun-dns-trial"))]
            reap_stopped_dns(&app, &state);
            sync_runtime_liveness(&app, &state);
            network_tick = network_tick.wrapping_add(1);
            if network_tick % 2 == 0 {
                sync_physical_network(&app, &state);
            }

            if last_orphan_sweep.elapsed() < Duration::from_secs(8) {
                continue;
            }
            last_orphan_sweep = Instant::now();

            let has_managed_runtime = state
                .runtime
                .lock()
                .map(|guard| guard.is_some())
                .unwrap_or(false);
            let has_starting_runtime = state
                .starting_runtime
                .lock()
                .map(|guard| guard.is_some())
                .unwrap_or(false);

            // Если приложение уже считает VPN остановленным, но локальные порты Xray
            // всё ещё заняты, значит остался зависший orphan-процесс. Добиваем только
            // процессы нашего core/config из runtime-папки, чужие VPN-клиенты не трогаем.
            if !has_managed_runtime && !has_starting_runtime && !runtime_busy_ports().is_empty() {
                let Ok(_serialization) = state.operation_lock.try_lock() else {
                    continue;
                };
                if state
                    .runtime
                    .lock()
                    .map(|runtime| runtime.is_some())
                    .unwrap_or(true)
                    || state
                        .starting_runtime
                        .lock()
                        .map(|runtime| runtime.is_some())
                        .unwrap_or(true)
                {
                    continue;
                }
                if stop_runtime_orphans_for_app(&app, &state, "watchdog_orphan_ports") {
                    let _ = restore_saved_proxy_state(&app, &state, "watchdog_orphan_ports");
                    let _ = app.emit("vkarmani://native-disconnect", "stopped");
                    refresh_tray_menu(&app);
                }
            }
        }
    });
}
