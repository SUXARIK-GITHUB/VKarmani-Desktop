use super::*;

fn write_interface_log_blocking(
    message: String,
    details: Option<String>,
    app: AppHandle,
) -> Result<(), String> {
    let line = details
        .filter(|value| !value.trim().is_empty())
        .map(|details| format!("{message} | {details}"))
        .unwrap_or(message);
    append_interface_event(&app, &line)
}

#[tauri::command]
pub(crate) async fn write_interface_log(
    message: String,
    details: Option<String>,
    app: AppHandle,
) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || {
        write_interface_log_blocking(message, details, app)
    })
    .await
    .map_err(|error| format!("Запись interface-лога была прервана: {error}"))?
}

fn write_routing_log_blocking(
    message: String,
    details: Option<String>,
    app: AppHandle,
) -> Result<(), String> {
    let line = details
        .filter(|value| !value.trim().is_empty())
        .map(|details| format!("{message} | {details}"))
        .unwrap_or(message);
    append_runtime_event(&app, &line)
}

#[tauri::command]
pub(crate) async fn write_routing_log(
    message: String,
    details: Option<String>,
    app: AppHandle,
) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || write_routing_log_blocking(message, details, app))
        .await
        .map_err(|error| format!("Запись runtime-лога была прервана: {error}"))?
}

#[tauri::command]
pub(crate) async fn public_ip_snapshot(
    mode: Option<String>,
    app: AppHandle,
) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || public_ip_snapshot_blocking(mode, app))
        .await
        .map_err(|error| format!("Проверка внешнего IP была прервана: {error}"))?
}

fn public_ip_snapshot_blocking(mode: Option<String>, app: AppHandle) -> Result<String, String> {
    let normalized_mode = mode.unwrap_or_else(|| "direct".to_string()).to_lowercase();

    if normalized_mode == "runtime" {
        let probe = connectivity_probe_blocking(app)?;
        return probe.public_ip.ok_or(probe.message);
    }

    let client = build_http_client(None, Duration::from_secs(4))?;
    fetch_public_ip(&client)
}

pub(crate) const CLIENT_STATE_MAX_BYTES: u64 = 2 * 1024 * 1024;
pub(crate) const SENSITIVE_CLIENT_STATE_MAX_BYTES: u64 = 8 * 1024 * 1024;
pub(crate) const ENCRYPTED_STATE_MAX_BYTES: u64 = SENSITIVE_CLIENT_STATE_MAX_BYTES * 3;
pub(crate) const VKARMANI_ACCESS_KEY_PREFIX: &str = "https://sub.vkarmani.com/";

pub(crate) fn normalize_access_key_for_native(value: &str) -> Result<String, String> {
    if value.len() > 8192 {
        return Err("Ключ VKarmani превышает допустимый размер.".into());
    }
    let normalized = value.trim().to_string();
    if !normalized
        .to_ascii_lowercase()
        .starts_with(VKARMANI_ACCESS_KEY_PREFIX)
    {
        return Err("Ключ VKarmani должен начинаться с https://sub.vkarmani.com/.".to_string());
    }
    if normalized.len() < VKARMANI_ACCESS_KEY_PREFIX.len() + 5 {
        return Err("Ключ VKarmani выглядит слишком коротким.".to_string());
    }
    Ok(normalized)
}

pub(crate) fn is_allowed_client_state_key(key: &str) -> bool {
    matches!(
        key,
        "settings"
            | "splitTunnelEntries"
            | "favoriteServerIds"
            | "selectedServerId"
            | "lastKnownServers"
    )
}

pub(crate) fn is_allowed_sensitive_client_state_key(key: &str) -> bool {
    matches!(key, "lastKnownServers")
}

pub(crate) fn read_client_state_map(
    app: &AppHandle,
) -> Result<serde_json::Map<String, Value>, String> {
    Ok(crate::compat_storage::snapshot(app)?.payload.public_state)
}

fn save_client_state_value_blocking(
    key: String,
    value: String,
    app: AppHandle,
) -> Result<(), String> {
    let _ = (key, value, app);
    Err(crate::compat_storage::reject_legacy_write())
}

fn load_client_state_value_blocking(key: String, app: AppHandle) -> Result<Option<String>, String> {
    let normalized_key = key.trim();
    if !is_allowed_client_state_key(normalized_key) {
        return Err("Недопустимый ключ клиентского состояния.".into());
    }

    let map = read_client_state_map(&app)?;
    Ok(map
        .get(normalized_key)
        .and_then(|value| serde_json::to_string(value).ok()))
}

fn clear_client_state_value_blocking(key: String, app: AppHandle) -> Result<(), String> {
    let _ = (key, app);
    Err(crate::compat_storage::reject_legacy_write())
}

#[tauri::command]
pub(crate) async fn save_client_state_value(
    key: String,
    value: String,
    app: AppHandle,
) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || save_client_state_value_blocking(key, value, app))
        .await
        .map_err(|error| format!("Сохранение настроек клиента было прервано: {error}"))?
}

#[tauri::command]
pub(crate) async fn load_client_state_value(
    key: String,
    app: AppHandle,
) -> Result<Option<String>, String> {
    tauri::async_runtime::spawn_blocking(move || load_client_state_value_blocking(key, app))
        .await
        .map_err(|error| format!("Загрузка настроек клиента была прервана: {error}"))?
}

#[tauri::command]
pub(crate) async fn clear_client_state_value(key: String, app: AppHandle) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || clear_client_state_value_blocking(key, app))
        .await
        .map_err(|error| format!("Очистка настроек клиента была прервана: {error}"))?
}

fn read_sensitive_client_state_map(
    app: &AppHandle,
) -> Result<serde_json::Map<String, Value>, String> {
    Ok(crate::compat_storage::snapshot(app)?.payload.protected)
}

fn save_sensitive_client_state_value_blocking(
    key: String,
    value: String,
    app: AppHandle,
) -> Result<(), String> {
    let _ = (key, value, app);
    Err(crate::compat_storage::reject_legacy_write())
}

fn load_sensitive_client_state_value_blocking(
    key: String,
    app: AppHandle,
) -> Result<Option<String>, String> {
    let normalized_key = key.trim();
    if !is_allowed_sensitive_client_state_key(normalized_key) {
        return Err("Недопустимый ключ защищённого клиентского состояния.".into());
    }

    let map = read_sensitive_client_state_map(&app)?;
    Ok(map
        .get(normalized_key)
        .and_then(|value| serde_json::to_string(value).ok()))
}

fn clear_sensitive_client_state_value_blocking(key: String, app: AppHandle) -> Result<(), String> {
    let _ = (key, app);
    Err(crate::compat_storage::reject_legacy_write())
}

#[tauri::command]
pub(crate) async fn save_sensitive_client_state_value(
    key: String,
    value: String,
    app: AppHandle,
) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || {
        save_sensitive_client_state_value_blocking(key, value, app)
    })
    .await
    .map_err(|error| format!("Сохранение защищённого кэша клиента было прервано: {error}"))?
}

#[tauri::command]
pub(crate) async fn load_sensitive_client_state_value(
    key: String,
    app: AppHandle,
) -> Result<Option<String>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        load_sensitive_client_state_value_blocking(key, app)
    })
    .await
    .map_err(|error| format!("Загрузка защищённого кэша клиента была прервана: {error}"))?
}

#[tauri::command]
pub(crate) async fn clear_sensitive_client_state_value(
    key: String,
    app: AppHandle,
) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || {
        clear_sensitive_client_state_value_blocking(key, app)
    })
    .await
    .map_err(|error| format!("Очистка защищённого кэша клиента была прервана: {error}"))?
}
#[cfg(target_os = "windows")]
pub(crate) fn encrypt_access_key(value: &str) -> Result<String, String> {
    let mut input = DataBlob {
        cb_data: value.len() as u32,
        pb_data: value.as_bytes().as_ptr() as *mut u8,
    };
    let mut output = DataBlob {
        cb_data: 0,
        pb_data: null_mut(),
    };

    let ok = unsafe {
        CryptProtectData(
            &mut input,
            null(),
            null_mut(),
            null_mut(),
            null_mut(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    };

    if ok == 0 {
        return Err(format!(
            "DPAPI CryptProtectData не смог зашифровать ключ: {}",
            std::io::Error::last_os_error()
        ));
    }

    let encrypted =
        unsafe { slice::from_raw_parts(output.pb_data, output.cb_data as usize).to_vec() };
    unsafe {
        LocalFree(output.pb_data as *mut core::ffi::c_void);
    }

    Ok(general_purpose::STANDARD.encode(encrypted))
}

#[cfg(target_os = "windows")]
pub(crate) fn decrypt_access_key(value: &str) -> Result<String, String> {
    let encrypted = general_purpose::STANDARD
        .decode(value.trim())
        .map_err(|error| format!("DPAPI blob повреждён или не является base64: {error}"))?;

    let mut input = DataBlob {
        cb_data: encrypted.len() as u32,
        pb_data: encrypted.as_ptr() as *mut u8,
    };
    let mut output = DataBlob {
        cb_data: 0,
        pb_data: null_mut(),
    };

    let ok = unsafe {
        CryptUnprotectData(
            &mut input,
            null_mut(),
            null_mut(),
            null_mut(),
            null_mut(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    };

    if ok == 0 {
        return Err(format!(
            "DPAPI CryptUnprotectData не смог расшифровать ключ: {}",
            std::io::Error::last_os_error()
        ));
    }

    let decrypted =
        unsafe { slice::from_raw_parts(output.pb_data, output.cb_data as usize).to_vec() };
    unsafe {
        LocalFree(output.pb_data as *mut core::ffi::c_void);
    }

    String::from_utf8(decrypted)
        .map_err(|error| format!("DPAPI вернул не UTF-8 ключ доступа: {error}"))
}

#[cfg(not(target_os = "windows"))]
pub(crate) fn encrypt_access_key(value: &str) -> Result<String, String> {
    let _ = value;
    Err("Защищённое хранилище требует Windows DPAPI; plaintext fallback запрещён.".into())
}

#[cfg(not(target_os = "windows"))]
pub(crate) fn decrypt_access_key(value: &str) -> Result<String, String> {
    let _ = value;
    Err("Защищённое хранилище требует Windows DPAPI; plaintext fallback запрещён.".into())
}

fn save_access_key_secure_blocking(value: String, app: AppHandle) -> Result<(), String> {
    let _ = (value, app);
    Err(crate::compat_storage::reject_legacy_write())
}

pub(crate) fn load_access_key_secure_blocking(app: AppHandle) -> Result<Option<String>, String> {
    crate::compat_storage::snapshot(&app)?
        .payload
        .access_key
        .map(|value| normalize_access_key_for_native(&value))
        .transpose()
}

fn clear_access_key_secure_blocking(app: AppHandle) -> Result<(), String> {
    let _ = app;
    Err(crate::compat_storage::reject_legacy_write())
}

#[tauri::command]
pub(crate) async fn save_access_key_secure(value: String, app: AppHandle) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || save_access_key_secure_blocking(value, app))
        .await
        .map_err(|error| format!("Сохранение ключа доступа было прервано: {error}"))?
}

#[tauri::command]
pub(crate) async fn load_access_key_secure(app: AppHandle) -> Result<Option<String>, String> {
    tauri::async_runtime::spawn_blocking(move || load_access_key_secure_blocking(app))
        .await
        .map_err(|error| format!("Загрузка ключа доступа была прервана: {error}"))?
}

#[tauri::command]
pub(crate) async fn clear_access_key_secure(app: AppHandle) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || clear_access_key_secure_blocking(app))
        .await
        .map_err(|error| format!("Очистка ключа доступа была прервана: {error}"))?
}
#[tauri::command]
pub(crate) fn bootstrap_info() -> BootstrapInfo {
    BootstrapInfo {
        version: env!("CARGO_PKG_VERSION").to_string(),
        platform: std::env::consts::OS.to_string(),
    }
}

pub(crate) fn clear_native_session_authorization(
    state: &tauri::State<AppState>,
) -> Result<(), String> {
    let mut authorization = state
        .session_authorization
        .lock()
        .map_err(|_| "Не удалось очистить native-сессию.".to_string())?;
    state
        .authorization_generation
        .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
    *authorization = None;
    *state
        .session_authorized
        .lock()
        .map_err(|_| "Не удалось обновить состояние авторизации.".to_string())? = false;
    Ok(())
}

pub(crate) fn ensure_native_session_authorized(
    app: &AppHandle,
    state: &tauri::State<AppState>,
) -> Result<(), String> {
    let is_authorized = *state
        .session_authorized
        .lock()
        .map_err(|_| "Не удалось проверить состояние авторизации.".to_string())?;
    if !is_authorized {
        return Err("Сначала войдите по ключу VKarmani, затем запускайте подключение.".into());
    }

    authorize_native_subscription(app, state, false, None)
}

#[tauri::command]
pub(crate) fn set_tray_update_state(
    available: bool,
    busy: bool,
    state: tauri::State<AppState>,
    app: AppHandle,
) -> Result<bool, String> {
    *state
        .tray_update_available
        .lock()
        .map_err(|_| "Не удалось обновить состояние обновлений в трее.".to_string())? = available;
    *state
        .tray_update_busy
        .lock()
        .map_err(|_| "Не удалось обновить статус проверки обновлений в трее.".to_string())? = busy;

    let _ = append_interface_event(
        &app,
        if busy {
            "Tray updater: действие обновления выполняется, пункт меню временно заблокирован."
        } else if available {
            "Tray updater: найдено обновление, пункт меню изменён на установку."
        } else {
            "Tray updater: обновлений нет, пункт меню изменён на проверку."
        },
    );
    refresh_tray_menu(&app);
    Ok(true)
}

fn set_session_authorized_blocking(
    authorized: bool,
    access_key: Option<String>,
    state: tauri::State<AppState>,
    app: AppHandle,
    requested_generation: Option<u64>,
) -> Result<bool, String> {
    if authorized {
        // Native-сессия больше не доверяет одному только renderer-состоянию.
        // Перед включением нативных команд подключения берём ключ из DPAPI и,
        // если renderer всё же передал ключ, требуем полного совпадения.
        let stored_access_key = load_access_key_secure_blocking(app.clone())?
            .ok_or_else(|| "Native-сессия не подтверждена: ключ не найден в защищённом хранилище Windows. Войдите по ключу ещё раз.".to_string())?;
        let stored_access_key_hash = sha256_hex_bytes(stored_access_key.as_bytes());

        if let Some(provided_access_key) = access_key
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            let normalized_provided_access_key =
                normalize_access_key_for_native(provided_access_key)?;
            let provided_hash = sha256_hex_bytes(normalized_provided_access_key.as_bytes());
            if provided_hash != stored_access_key_hash {
                clear_native_session_authorization(&state)?;
                return Err("Native-сессия не подтверждена: ключ renderer не совпадает с защищённым DPAPI-хранилищем.".to_string());
            }
        }

        let needs_initial_verification = state
            .session_authorization
            .lock()
            .map_err(|_| "Не удалось проверить native-сессию.".to_string())?
            .is_none();
        authorize_native_subscription(
            &app,
            &state,
            needs_initial_verification,
            requested_generation,
        )?;
    } else {
        clear_native_session_authorization(&state)?;
    }

    let _ = append_interface_event(
        &app,
        if authorized {
            "Сессия ЛК активна: native-сессия подтверждена и меню трея обновлено."
        } else {
            "Сессия ЛК завершена: native-сессия очищена и меню трея обновлено."
        },
    );
    refresh_tray_menu(&app);
    Ok(authorized)
}

#[tauri::command]
pub(crate) async fn set_session_authorized(
    authorized: bool,
    access_key: Option<String>,
    app: AppHandle,
) -> Result<bool, String> {
    let generation = app
        .state::<AppState>()
        .authorization_generation
        .load(std::sync::atomic::Ordering::Acquire);
    if !authorized {
        clear_native_session_authorization(&app.state::<AppState>())?;
        refresh_tray_menu(&app);
        return Ok(false);
    }
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<AppState>();
        set_session_authorized_blocking(
            authorized,
            access_key,
            state,
            app.clone(),
            Some(generation),
        )
    })
    .await
    .map_err(|_| "Проверка native-сессии прервана.".to_string())?
}

#[tauri::command]
pub(crate) async fn runtime_status(app: AppHandle) -> RuntimeStatus {
    let app_for_task = app.clone();
    match tauri::async_runtime::spawn_blocking(move || {
        let state = app_for_task.state::<AppState>();
        build_runtime_status(&app_for_task, state)
    })
    .await
    {
        Ok(status) => status,
        Err(_) => {
            let state = app.state::<AppState>();
            build_runtime_status(&app, state)
        }
    }
}

pub(crate) fn wait_for_xray_runtime_ready(
    app: &AppHandle,
    state: &tauri::State<AppState>,
    child: &mut Child,
    log_path: &Path,
    core_working_dir: &Path,
    network_mode: &str,
) -> Result<(), String> {
    let timeout = if network_mode == "tun" {
        Duration::from_millis(15_000)
    } else {
        Duration::from_millis(10_000)
    };
    let started_at = Instant::now();
    loop {
        check_current_operation(state)?;
        if let Some(status) = child
            .try_wait()
            .map_err(|error| format!("Не удалось проверить статус Xray-core: {error}"))?
        {
            let code = status.code();
            if let Ok(mut exit_guard) = state.last_exit_code.lock() {
                *exit_guard = code;
            }
            let log_excerpt = read_runtime_log_excerpt(log_path, 8);
            let joined_excerpt = log_excerpt.join(" | ");
            let _ = append_runtime_event(
                app,
                &format!(
                    "Xray-core завершился сразу после старта. Exit code: {:?}",
                    code
                ),
            );

            if joined_excerpt.to_ascii_lowercase().contains("wintun.dll") {
                return Err(format!(
                    "Xray-core не смог запустить TUN: отсутствует или не загружается wintun.dll рядом с xray.exe. Проверьте {}.",
                    core_working_dir.display()
                ));
            }

            if !joined_excerpt.is_empty() {
                return Err(format!(
                    "Xray-core завершился сразу после запуска. Exit code: {:?}. Последние строки xray-runtime.log: {}",
                    code,
                    joined_excerpt
                ));
            }

            return Err(format!(
                "Xray-core завершился сразу после запуска. Exit code: {:?}. Проверьте xray-runtime.log.",
                code
            ));
        }

        let owned_ready = runtime_listeners_ready(child)?;
        let ports_state = format!("ownedListeners={owned_ready}");

        if owned_ready {
            let _ =
                append_runtime_event(app, &format!("Xray локальные порты готовы: {ports_state}."));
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
                "Xray запущен, но локальные порты не стали готовы за {} мс ({ports_state}). {binds}. {details}",
                timeout.as_millis()
            ));
        }

        std::thread::sleep(Duration::from_millis(90));
    }
}

#[tauri::command]
#[expect(
    clippy::too_many_arguments,
    reason = "Existing Tauri named-argument IPC contract; grouping fields would break the frontend wire API"
)]
pub(crate) async fn request_connect(
    server_id: String,
    server_label: String,
    server_fingerprint: Option<String>,
    runtime_template: Value,
    canonical_template_json: String,
    network_mode: Option<String>,
    tun_routing_mode: Option<String>,
    ip_stack: Option<String>,
    reconnect: Option<bool>,
    connect_attempt: Option<ConnectAttempt>,
    split_tunnel_entries: Option<Vec<SplitTunnelEntryPayload>>,
    routing_exclusions: Option<RoutingExclusionSettingsPayload>,
    app: AppHandle,
) -> Result<RuntimeStatus, String> {
    let (runtime_template, verified_fingerprint) = verified_template_identity(
        &runtime_template,
        &canonical_template_json,
        server_fingerprint.as_deref(),
    )?;
    let requested_generation = app
        .state::<AppState>()
        .operation_generation
        .load(std::sync::atomic::Ordering::Acquire);
    tauri::async_runtime::spawn_blocking(move || {
        request_connect_blocking(ConnectRequest {
            server_id,
            server_label,
            server_fingerprint: Some(verified_fingerprint),
            runtime_template,
            network_mode,
            tun_routing_mode,
            ip_stack,
            reconnect,
            connect_attempt,
            split_tunnel_entries,
            routing_exclusions,
            app,
            requested_generation,
        })
    })
    .await
    .map_err(|error| format!("Подключение Xray было прервано: {error}"))?
}

pub(crate) fn validate_xray_config_with_core(
    core_path: &Path,
    config_path: &Path,
    expected_config_hash: &str,
) -> Result<(), String> {
    check_xray_config_with_core(core_path, config_path, expected_config_hash, false)
}

pub(crate) fn compile_xray_tun_config_with_core(
    core_path: &Path,
    config_path: &Path,
    expected_config_hash: &str,
) -> Result<(), String> {
    check_xray_config_with_core(core_path, config_path, expected_config_hash, true)
}

fn check_xray_config_with_core(
    core_path: &Path,
    config_path: &Path,
    expected_config_hash: &str,
    compile_only: bool,
) -> Result<(), String> {
    let mut integrity = prepare_core_launch(core_path, Some((config_path, expected_config_hash)))?;
    let core_path = integrity.core.as_path();
    let input = integrity
        .stdin_config
        .take()
        .ok_or("CONFIG_STDIN_MISSING")?;
    let core_working_dir = core_path.parent().ok_or_else(|| {
        "Не удалось определить рабочую папку Xray-core для проверки config.".to_string()
    })?;

    let mut command = Command::new(core_path);
    command
        .current_dir(core_working_dir)
        .env("XRAY_LOCATION_ASSET", core_working_dir)
        .env("XRAY_LOCATION_CONFIG", core_working_dir);
    if compile_only {
        // The pinned core's converter builds the typed config without core.New.
        command.args(["convert", "pb", "-debug", "-type"]);
    } else {
        command.args(["run", "-test", "-config"]);
    }
    command.arg("stdin:").stdin(Stdio::piped());

    let result = run_command_with_timeout_and_input(
        command,
        Duration::from_secs(8),
        "xray config test",
        Some(input),
    )
    .map(|_| ());
    if compile_only {
        // Converter output can include provider settings. Never log it.
        return result.map_err(|_| "XRAY_TUN_CONFIG_COMPILE_FAILED".into());
    }
    result
        .map_err(|error| format!("Xray-core не принял runtime-конфиг. Подключение остановлено до запуска процесса: {error}"))
}

fn remove_startup_runtime_config(app: &AppHandle, config_path: &Path, reason: &str) {
    if fs::remove_file(config_path).is_ok() {
        let _ = append_runtime_event(
            app,
            &format!("Временный Xray runtime config удалён после ошибки старта ({reason})."),
        );
    }
}

struct ConnectRequest {
    server_id: String,
    server_label: String,
    server_fingerprint: Option<String>,
    runtime_template: RuntimeTemplate,
    network_mode: Option<String>,
    tun_routing_mode: Option<String>,
    ip_stack: Option<String>,
    reconnect: Option<bool>,
    connect_attempt: Option<ConnectAttempt>,
    split_tunnel_entries: Option<Vec<SplitTunnelEntryPayload>>,
    routing_exclusions: Option<RoutingExclusionSettingsPayload>,
    app: AppHandle,
    requested_generation: u64,
}

fn request_connect_blocking(request: ConnectRequest) -> Result<RuntimeStatus, String> {
    let ConnectRequest {
        server_id,
        server_label,
        server_fingerprint,
        runtime_template,
        network_mode,
        tun_routing_mode,
        ip_stack,
        reconnect,
        connect_attempt,
        split_tunnel_entries,
        routing_exclusions,
        app,
        requested_generation,
    } = request;
    ensure_tun_process_admission(
        network_mode.as_deref(),
        tun_routing_mode.as_deref(),
        split_tunnel_entries.as_deref().unwrap_or_default(),
    )
    .map_err(|error| format!("CONNECT_PREFLIGHT: {error}"))?;
    let state = app.state::<AppState>();
    if state
        .stop_requested
        .load(std::sync::atomic::Ordering::Acquire)
    {
        return Err("OPERATION_CANCELLED: отключение ещё выполняется.".into());
    }
    ensure_native_session_authorized(&app, &state)?;

    if runtime_template.family.to_lowercase() != "xray" {
        return Err("Сейчас поддерживается только Xray runtime family.".into());
    }
    validate_runtime_template(&runtime_template)?;
    let mut _operation_guard =
        if let Some(after) = connect_attempt.as_ref().and_then(|a| a.after.as_ref()) {
            begin_connect_recovery(
                &app,
                &state,
                after,
                requested_generation,
                Duration::from_secs(45),
            )?
        } else {
            acquire_operation_lock(&state, Duration::from_secs(8), "connect")?
        };
    if let Some(attempt) = connect_attempt {
        _operation_guard.identify_connect(attempt.id)?;
    }
    if state
        .operation_generation
        .load(std::sync::atomic::Ordering::Acquire)
        != requested_generation
    {
        return Err("OPERATION_CANCELLED: подключение отменено до изменения runtime.".into());
    }

    let core_path = resolve_core_path(&app).ok_or_else(|| core_not_found_message(&app))?;
    ensure_core_launchable(&core_path)?;

    let normalized_network_mode = match network_mode
        .unwrap_or_else(|| "proxy".to_string())
        .to_lowercase()
        .as_str()
    {
        "tun" => "tun".to_string(),
        _ => "proxy".to_string(),
    };

    let normalized_ip_stack = match ip_stack
        .unwrap_or_else(|| "ipv4".to_string())
        .trim()
        .to_lowercase()
        .as_str()
    {
        "ipv6" | "6" => "ipv6".to_string(),
        _ => "ipv4".to_string(),
    };

    if normalized_network_mode == "tun" && normalized_ip_stack == "ipv6" {
        return Err("IPv6 режим сейчас доступен только для Proxy. TUN оставлен IPv4-only, чтобы не получить IPv6 loop/leak при переключении маршрутов Windows. Выберите IPv4 или используйте Proxy режим.".into());
    }

    let reconnect_requested = reconnect.unwrap_or(false);

    let policy_mode = tun_routing_mode.as_deref().unwrap_or("selected");
    let stored_entries = split_tunnel_entries.unwrap_or_default();
    let active_split_tunnel_entries = if normalized_network_mode == "tun" {
        active_policy_entries(&stored_entries, policy_mode)
            .map_err(|e| format!("CONNECT_PREFLIGHT: {e}"))?
    } else {
        vec![]
    };

    let (outbound_host, outbound_port) = extract_outbound_address_and_port(&runtime_template);

    if normalized_network_mode == "tun"
        && outbound_host
            .as_deref()
            .map(|value| value.trim())
            .unwrap_or_default()
            .is_empty()
    {
        return Err("TUN режим не может стартовать: в runtime-конфиге не удалось определить адрес VPN-сервера. Выберите другой сервер или используйте Proxy режим.".into());
    }

    #[cfg(target_os = "windows")]
    if normalized_network_mode == "tun" && !is_process_elevated()? {
        return Err("TUN режим требует запуска VKarmani с правами администратора, иначе Windows не даст создать маршруты. Откройте настройки клиента и включите запуск от администратора или перезапустите приложение вручную от имени администратора.".into());
    }

    let request_hash = sha256_hex_bytes(
        serde_json::to_string(&json!({
            "templateHash": server_fingerprint, "mode": normalized_network_mode,
            "ipStack": normalized_ip_stack, "policyMode": policy_mode, "policies": active_split_tunnel_entries,
            "exclusions": routing_exclusions,
        }))
        .map_err(|_| "Не удалось вычислить request identity".to_string())?
        .as_bytes(),
    );
    let already_active = !reconnect_requested
        && state
            .runtime
            .lock()
            .map(|mut runtime| {
                runtime.as_mut().is_some_and(|runtime| {
                    runtime.server_id == server_id
                        && runtime.request_hash == request_hash
                        && matches!(runtime.child.try_wait(), Ok(None))
                })
            })
            .unwrap_or(false);
    if already_active {
        if normalized_network_mode == "tun" {
            let mut slot = state
                .runtime
                .lock()
                .map_err(|_| "NETWORK_RUNTIME_UNAVAILABLE")?;
            reconfirm_tun_runtime(&app, slot.as_mut().ok_or("NETWORK_RUNTIME_UNAVAILABLE")?)?;
            _operation_guard.check()?;
        }
        _operation_guard.commit();
        drop(_operation_guard);
        return Ok(build_runtime_status(&app, state));
    }

    let prepared_policy = if normalized_network_mode == "tun" {
        Some(
            build_split_tunnel_rule_plan_for_mode(&active_split_tunnel_entries, policy_mode)
                .map_err(|error| format!("CONNECT_PREFLIGHT: {error}"))?,
        )
    } else {
        None
    };

    // Pure adapters and read-only physical/service discovery finish before stopping the old runtime.
    let outbound_ips = if normalized_network_mode == "tun" {
        let host = outbound_host
            .as_deref()
            .ok_or("CONNECT_PREFLIGHT: TUN_ENDPOINT_MISSING")?;
        resolve_ipv4_addresses(host, outbound_port)
            .map_err(|error| format!("CONNECT_PREFLIGHT: {error}"))?
    } else {
        // Proxy does not need an IPv4 route endpoint. Leave DNS and IPv6
        // selection to the imported Xray profile instead of querying twice.
        Vec::new()
    };
    let outbound_ip_display = if outbound_ips.is_empty() {
        "—".to_string()
    } else {
        outbound_ips.join(",")
    };
    #[cfg(target_os = "windows")]
    let physical_route = if normalized_network_mode == "tun" {
        Some(default_route_snapshot().map_err(|error| format!("CONNECT_PREFLIGHT: {error}"))?)
    } else {
        None
    };
    #[cfg(target_os = "windows")]
    let send_through_ip = physical_route.as_ref().map(|route| route.source_ip.clone());
    #[cfg(not(target_os = "windows"))]
    let send_through_ip: Option<String> = None;
    #[cfg(not(target_os = "windows"))]
    let physical_route: Option<DefaultRouteSnapshot> = None;

    if normalized_network_mode == "tun" && send_through_ip.is_none() {
        return Err("CONNECT_PREFLIGHT: Не удалось определить локальный IPv4 адрес активного сетевого адаптера для TUN режима. Подключитесь к сети без VPN/виртуального адаптера и попробуйте снова.".into());
    }

    let output_dir = runtime_output_dir(&app)?;
    let _ = cleanup_runtime_config_files(&app);
    let config_path = output_dir.join(format!(
        "xray-config-{}-{}.json",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let runtime_trace_path = runtime_log_path(&app)?;
    let log_path = runtime_trace_path.clone();

    let (mut config, split_tunnel_plan, routing_exclusion_plan) = build_xray_config_with_plan(
        &runtime_template,
        &normalized_network_mode,
        &normalized_ip_stack,
        send_through_ip.as_deref(),
        prepared_policy,
        routing_exclusions.as_ref(),
        Some(runtime_trace_path.as_path()),
    )
    .map_err(|error| format!("CONNECT_PREFLIGHT: {error}"))?;

    let mut tun_interface_plan = None;
    #[cfg(target_os = "windows")]
    if let Some(route) = physical_route.as_ref() {
        let disabled_components = read_windows_registry_value(
            r"HKLM\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters",
            "DisabledComponents",
        )
        .and_then(|value| parse_windows_registry_dword(&value));
        let interface = TunInterfacePlan {
            ipv6_guard: !ipv6_globally_disabled(disabled_components),
            adapter_dns: split_tunnel_plan.default_vpn,
        };
        for inbound in config["inbounds"]
            .as_array_mut()
            .ok_or("TUN_CONFIG_INBOUNDS")?
        {
            if inbound["protocol"] == "tun" {
                inbound["settings"]["gateway"] = json!(interface.gateways());
            }
        }
        tun_interface_plan = Some(interface);
        bind_tun_outbounds(&mut config, &route.interface_alias)
            .map_err(|error| format!("CONNECT_PREFLIGHT: {error}"))?;
        if split_tunnel_plan.default_vpn {
            pin_tun_peer(&mut config, &runtime_template, &outbound_ips);
        }
    }

    let config_text = serde_json::to_string(&config)
        .map_err(|error| format!("Не удалось сериализовать config: {error}"))?;
    let traffic_inbound_tags = client_traffic_inbound_tags(&config)?;
    let config_hash = sha256_hex_bytes(config_text.as_bytes());
    _operation_guard.check()?;
    _operation_guard.stage("validating")?;
    validate_or_create_log(&runtime_trace_path)
        .map_err(|error| format!("CONNECT_PREFLIGHT: CONNECT_LOG: {error}"))?;
    let mut prepared_config = PreparedRuntimeConfig::write(&config_path, config_text.as_bytes())
        .map_err(|error| format!("CONNECT_PREFLIGHT: {error}"))?;
    {
        // Xray -test constructs TUN even without server.Start. Validate the
        // provider/routing/DNS graph without constructing a competing adapter.
        let projection = config_preflight_projection(&config)
            .map_err(|error| format!("CONNECT_PREFLIGHT: {error}"))?;
        let bytes = serde_json::to_vec(&projection)
            .map_err(|_| "CONNECT_PREFLIGHT: CONFIG_SERIALIZE".to_string())?;
        let projection_path = config_path.with_extension("preflight.json");
        let _projection = PreparedRuntimeConfig::write(&projection_path, &bytes)
            .map_err(|error| format!("CONNECT_PREFLIGHT: {error}"))?;
        validate_xray_config_with_core(&core_path, &projection_path, &sha256_hex_bytes(&bytes))
            .map_err(|error| format!("CONNECT_PREFLIGHT: {error}"))?;
    }
    if tun_interface_plan.is_some() {
        compile_xray_tun_config_with_core(&core_path, &config_path, &config_hash)
            .map_err(|error| format!("CONNECT_PREFLIGHT: {error}"))?;
        let switching_owned_tun = state
            .runtime
            .lock()
            .map_err(|_| "NETWORK_RUNTIME_UNAVAILABLE")?
            .as_ref()
            .is_some_and(|runtime| runtime.network_mode == "tun");
        if !switching_owned_tun {
            // Refuse unresolved identities before stopping a working Proxy.
            // Existing own TUN must release its session before final admission.
            preflight_owned_tun_adapter(&app)?;
        }
    }
    _operation_guard.check()?;
    _operation_guard.stage("stopping")?;
    stop_managed_or_starting_runtime(
        &app,
        &state,
        !reconnect_requested || normalized_network_mode == "tun",
        "connect_preflight",
    )?;
    let mut failed_connect = FailedConnectRollback::new(|| {
        if let Err(error) = restore_saved_proxy_state(&app, &state, "connect_failed_after_stop") {
            let _ = append_runtime_event(&app, &format!("PROXY_CLEANUP_INCOMPLETE: {error}"));
        }
        if let Ok(mut connected) = state.connected.lock() {
            *connected = false;
        }
        if let Ok(mut label) = state.active_server_label.lock() {
            *label = None;
        }
    });
    if normalized_network_mode == "tun" {
        cleanup_tun_routes_for_app(&app, TUN_INTERFACE_NAME, &outbound_ips).map_err(|error| {
            format!("Не удалось подготовить Windows-маршруты для TUN режима: {error}")
        })?;
    }
    if let Err(first_release_error) = wait_for_runtime_ports_release(if reconnect_requested {
        Duration::from_secs(6)
    } else {
        Duration::from_secs(4)
    }) {
        let _ = append_runtime_event(
            &app,
            &format!("Локальные порты не освободились с первой попытки, выполняю повторную очистку Xray перед стартом нового сервера: {first_release_error}"),
        );
        wait_for_runtime_ports_release(Duration::from_secs(4)).map_err(|second_release_error| {
            format!("{first_release_error}; повторная очистка Xray не освободила порты: {second_release_error}")
        })?;
    }
    if reconnect_requested {
        let _ = append_runtime_event(&app, "Старый Xray остановлен, локальные порты освобождены, запускаем выбранный сервер без наложения процессов.");
    }
    ensure_runtime_ports_available()?;

    // TUN construction belongs exclusively to the owned runtime launch.
    _operation_guard.stage("validating")?;
    if tun_interface_plan.is_none() {
        validate_xray_config_with_core(&core_path, &config_path, &config_hash)?;
    }
    _operation_guard.check()?;

    if normalized_network_mode == "tun" {
        let core_dir = core_path.parent().map(|value| value.to_path_buf());
        let geoip_status = core_dir
            .as_ref()
            .map(|dir| {
                let path = dir.join("geoip.dat");
                if !path.exists() {
                    "нет файла".to_string()
                } else {
                    verify_core_manifest_artifact(&path, "geoip.dat")
                        .map(|_| "ok".to_string())
                        .unwrap_or_else(|error| error)
                }
            })
            .unwrap_or_else(|| "не удалось определить папку core".to_string());
        let geosite_status = core_dir
            .as_ref()
            .map(|dir| {
                let path = dir.join("geosite.dat");
                if !path.exists() {
                    "нет файла".to_string()
                } else {
                    verify_core_manifest_artifact(&path, "geosite.dat")
                        .map(|_| "ok".to_string())
                        .unwrap_or_else(|error| error)
                }
            })
            .unwrap_or_else(|| "не удалось определить папку core".to_string());
        let wintun_status = core_dir
            .as_ref()
            .map(|dir| {
                let path = dir.join("wintun.dll");
                if !path.exists() {
                    "нет файла".to_string()
                } else {
                    validate_core_sidecar_path(&path, "wintun.dll")
                        .map(|_| "ok".to_string())
                        .unwrap_or_else(|error| error)
                }
            })
            .unwrap_or_else(|| "не удалось определить папку core".to_string());
        let wintun_exists = wintun_status == "ok";
        let _ = append_runtime_event(
            &app,
            &format!(
                "TUN diagnostics: core={} | config={} | runtimeLog={} | geoip.dat={} | geosite.dat={} | wintun.dll={} | outboundHost={} | outboundIPv4={} | sendThrough={}",
                core_path.display(),
                config_path.display(),
                log_path.display(),
                geoip_status,
                geosite_status,
                wintun_status,
                outbound_host.as_deref().unwrap_or("—"),
                outbound_ip_display.as_str(),
                send_through_ip.as_deref().unwrap_or("—")
            ),
        );
        let _ = append_runtime_event(
            &app,
            &format!(
                "TUN physical interface binding: {} IPv4 endpoint(s): {}; no global endpoint /32 routes.",
                outbound_ips.len(),
                outbound_ip_display.as_str()
            ),
        );

        if !wintun_exists {
            remove_startup_runtime_config(&app, &config_path, "wintun_missing_or_invalid");
            return Err(format!(
                "TUN режим не может стартовать: рядом с xray.exe отсутствует или повреждён wintun.dll ({wintun_status}). Положите официальный amd64 wintun.dll в {} и повторите подключение.",
                core_dir
                    .as_ref()
                    .map(|dir| dir.display().to_string())
                    .unwrap_or_else(|| "resources/core/windows".to_string())
            ));
        }
    }

    append_runtime_event(
        &app,
        &format!(
            "Запуск Xray runtime для {server_label} · mode={} · protocol={} · reconnect={} · remarks={}",
            normalized_network_mode,
            runtime_template.protocol,
            reconnect_requested,
            runtime_template.remarks.unwrap_or_else(|| "—".into())
        ),
    )?;

    if normalized_network_mode == "tun" {
        let _ = append_runtime_event(
            &app,
            &format!(
                "TUN selective mode: {} app rule(s), {} service rule(s), total process matches {}.",
                split_tunnel_plan.resolved_apps,
                split_tunnel_plan.resolved_services,
                split_tunnel_plan.process_matches.len()
            ),
        );

        for note in &split_tunnel_plan.skipped_notes {
            let _ = append_runtime_event(&app, note);
        }
    }

    if !routing_exclusion_plan.domain_rules.is_empty()
        || !routing_exclusion_plan.ip_rules.is_empty()
    {
        let _ = append_runtime_event(
            &app,
            &format!(
                "Routing exclusions active: {} domain rule(s), {} IPv4/CIDR rule(s) routed direct outside VPN.",
                routing_exclusion_plan.domain_rules.len(),
                routing_exclusion_plan.ip_rules.len()
            ),
        );
    }

    for note in &routing_exclusion_plan.skipped_notes {
        let _ = append_runtime_event(&app, note);
    }

    let core_working_dir = match core_path.parent() {
        Some(dir) => dir,
        None => {
            remove_startup_runtime_config(&app, &config_path, "core_working_dir_missing");
            return Err(
                "Не удалось определить рабочую папку Xray-core для запуска runtime.".to_string(),
            );
        }
    };

    _operation_guard.stage("starting")?;
    let expected_adapter = if tun_interface_plan.is_some() {
        prepare_owned_tun_adapter(&app)?
    } else {
        None
    };
    _operation_guard.check()?;
    #[cfg(all(windows, feature = "tun-dns-trial"))]
    let dns_guard = tun_dns_trial::arm(tun_interface_plan, physical_route.as_ref(), None)?;
    #[cfg(all(windows, feature = "tun-dns-trial"))]
    _operation_guard.check()?;
    let (child, input) =
        match spawn_xray_runtime_child(&core_path, &config_path, &log_path, &config_hash) {
            Ok(child) => child,
            Err(error) => {
                remove_startup_runtime_config(&app, &config_path, "xray_spawn_failed");
                return Err(error);
            }
        };
    let mut child = PendingXray::new(
        child,
        app.clone(),
        normalized_network_mode.clone(),
        outbound_ips.clone(),
    );
    #[cfg(all(windows, feature = "tun-dns-trial"))]
    {
        child.dns_guard = dns_guard;
    }
    let child_pid = child.id();
    remember_starting_runtime(
        &state,
        StartingCore {
            pid: child_pid,
            config_hash: config_hash.clone(),
        },
    );

    _operation_guard.check()?;
    send_runtime_config(&mut child, input)?;
    if let Err(error) = wait_for_xray_runtime_ready(
        &app,
        &state,
        &mut child,
        &log_path,
        core_working_dir,
        &normalized_network_mode,
    ) {
        let _ = append_runtime_event(
            &app,
            &format!(
                "Xray runtime не стал готовым после запуска, выполняю аварийную очистку: {error}"
            ),
        );
        return Err(error);
    }

    let tun_adapter = if let Some(interface) = tun_interface_plan {
        _operation_guard.stage("configuring-routes")?;
        let adapter = configure_tun_routes(
            &app,
            TUN_INTERFACE_NAME,
            interface,
            expected_adapter.as_ref(),
            &mut child,
        )
        .map_err(|error| {
            format!("Не удалось подготовить Windows-маршруты для TUN режима: {error}")
        })?;
        std::thread::sleep(Duration::from_millis(250));
        confirm_tun_routes_ready(&app, interface, &adapter)?;
        // Xray v26.10.31 can keep its listeners alive while rejecting dials
        // bound to a physical interface that changed after preflight.
        let observed = current_physical_binding()?;
        #[cfg(all(windows, feature = "tun-dns-trial"))]
        tun_dns_trial::confirm(child.dns_guard.as_ref(), tun_interface_plan, &observed)?;
        confirm_tun_physical_binding(physical_route.as_ref(), Ok(observed))?;
        let _ = append_runtime_event(
            &app,
            "TUN routes confirmed; per-process TCP/UDP egress not measured.",
        );
        Some(adapter)
    } else {
        None
    };

    if let Some(status) = child.try_wait().map_err(|error| {
        format!("Не удалось проверить Xray перед завершением подключения: {error}")
    })? {
        let code = status.code();
        if let Ok(mut exit_guard) = state.last_exit_code.lock() {
            *exit_guard = code;
        }
        return Err(format!(
            "Xray остановился до завершения подключения. Exit code: {:?}. Подключение не было помечено активным.",
            code
        ));
    }

    if !runtime_listeners_ready(&mut child)? {
        return Err(
            "XRAY_CONNECT_LISTENERS_LOST: локальные listener утрачены до завершения подключения."
                .into(),
        );
    }
    _operation_guard.stage("publishing")?;
    if let Some(adapter) = tun_adapter {
        record_owned_tun_adapter(&app, adapter, &mut child)?;
        _operation_guard.check()?;
    }

    if let Ok(mut guard) = state.active_server_label.lock() {
        *guard = Some(server_label.clone());
    }

    if let Ok(mut exit_guard) = state.last_exit_code.lock() {
        *exit_guard = None;
    }

    {
        let mut runtime_guard = state
            .runtime
            .lock()
            .map_err(|_| "Не удалось опубликовать Xray runtime.".to_string())?;
        *runtime_guard = Some(ManagedCore {
            child: child.commit(),
            core_path: core_path.to_string_lossy().to_string(),
            config_path: config_path.to_string_lossy().to_string(),
            config_hash,
            request_hash,
            log_path: log_path.to_string_lossy().to_string(),
            server_id: server_id.clone(),
            server_fingerprint: server_fingerprint
                .clone()
                .filter(|value| !value.trim().is_empty()),
            started_at: unix_now_string(),
            telemetry_epoch: next_telemetry_epoch(),
            traffic_inbound_tags,
            network_mode: normalized_network_mode.clone(),
            tun_interface_name: if normalized_network_mode == "tun" {
                Some(TUN_INTERFACE_NAME.to_string())
            } else {
                None
            },
            tun_interface_plan,
            tun_server_ips: if normalized_network_mode == "tun" {
                outbound_ips.clone()
            } else {
                Vec::new()
            },
            self_restart_count: 0,
            last_self_restart_at: None,
            physical_binding: physical_route,
        });
    }
    if let Ok(mut guard) = state.connected.lock() {
        *guard = true;
    }

    clear_starting_runtime(&state, child_pid);
    failed_connect.commit();
    prepared_config.commit();

    let _ = app.emit("vkarmani://native-connect", server_id);
    let _ = app.emit("vkarmani://native-status", server_label);
    refresh_tray_menu(&app);

    _operation_guard.commit();
    let status = build_runtime_status(&app, app.state::<AppState>());
    drop(_operation_guard);
    Ok(status)
}

#[tauri::command]
pub(crate) async fn rollback_failed_connect(
    expected_config_path: String,
    app: AppHandle,
) -> Result<RuntimeStatus, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<AppState>();
        let mut operation =
            acquire_operation_lock(&state, Duration::from_secs(6), "failed-connect-rollback")?;
        {
            let runtime = state
                .runtime
                .lock()
                .map_err(|_| "Runtime state повреждён")?;
            require_runtime_config_identity(
                runtime.as_ref().map(|runtime| runtime.config_path.as_str()),
                &expected_config_path,
            )?;
        }
        // Ownership is checked BEFORE cancellation flags, generation or network state.
        operation.stage("stopping")?;
        stop_managed_or_starting_runtime(&app, &state, true, "failed-connect-rollback")?;
        restore_saved_proxy_state(&app, &state, "failed-connect-rollback")?;
        operation.commit();
        Ok(build_runtime_status(&app, app.state::<AppState>()))
    })
    .await
    .map_err(|_| "Откат подключения был прерван".to_string())?
}

// Stop announcements and successful cleanup must update the flag and
// generation together, even while the operation lease is held by Connect.
fn announce_disconnect(state: &AppState) -> Result<u64, String> {
    use std::sync::atomic::Ordering;
    let _machine = state
        .operation_machine
        .lock()
        .map_err(|_| "NETWORK_RUNTIME_UNAVAILABLE")?;
    state.stop_requested.store(true, Ordering::Release);
    Ok(state
        .operation_generation
        .fetch_add(1, Ordering::AcqRel)
        .wrapping_add(1))
}

fn finish_network_cleanup(state: &AppState, generation: u64) -> Result<(), String> {
    use std::sync::atomic::Ordering;
    let _machine = state
        .operation_machine
        .lock()
        .map_err(|_| "NETWORK_RUNTIME_UNAVAILABLE")?;
    if state.operation_generation.load(Ordering::Acquire) != generation {
        return Err("OPERATION_CANCELLED: поступил новый запрос отключения.".into());
    }
    state.stop_requested.store(false, Ordering::Release);
    Ok(())
}

#[test]
fn p038_successful_repair_releases_only_the_failed_stop_generation() {
    use std::sync::atomic::Ordering;
    let state = AppState::default();
    let failed = announce_disconnect(&state).unwrap();
    assert!(state.stop_requested.load(Ordering::Acquire));
    let newer = announce_disconnect(&state).unwrap();
    assert!(finish_network_cleanup(&state, failed).is_err());
    assert!(state.stop_requested.load(Ordering::Acquire));
    finish_network_cleanup(&state, newer).unwrap();
    assert!(!state.stop_requested.load(Ordering::Acquire));
    assert_eq!(state.operation_generation.load(Ordering::Acquire), newer);
}

#[tauri::command]
pub(crate) async fn request_disconnect(app: AppHandle) -> Result<RuntimeStatus, String> {
    let generation = announce_disconnect(&app.state::<AppState>())?;
    tauri::async_runtime::spawn_blocking(move || disconnect_generation(app, generation))
        .await
        .map_err(|error| format!("Отключение Xray было прервано: {error}"))?
}

pub(crate) fn request_disconnect_blocking(app: AppHandle) -> Result<RuntimeStatus, String> {
    let generation = announce_disconnect(&app.state::<AppState>())?;
    disconnect_generation(app, generation)
}

fn disconnect_generation(app: AppHandle, generation: u64) -> Result<RuntimeStatus, String> {
    let state = app.state::<AppState>();
    release_network(&app, &state, generation, false)?;
    Ok(build_runtime_status(&app, state))
}

// The last Windows shutdown notification may be the only event we get.
// Reuse the owned disconnect path without touching the event loop or tray.
// Bound the callback even if an OS call hangs. An interrupted cleanup still
// has its durable ownership records for recovery at the next launch.
pub(crate) fn disconnect_at_session_end(app: AppHandle) {
    let (done, completion) = std::sync::mpsc::channel();
    if std::thread::Builder::new()
        .name("network-session-end".into())
        .spawn(move || {
            let state = app.state::<AppState>();
            let result = announce_disconnect(&state)
                .and_then(|generation| release_network(&app, &state, generation, true));
            let message = if result.is_ok() {
                "Обработка сетевого выхода при завершении сеанса выполнена."
            } else {
                "При завершении сеанса очистка сети не подтверждена."
            };
            let _ = append_runtime_event(&app, message);
            let _ = done.send(());
        })
        .is_ok()
    {
        let _ = completion.recv_timeout(Duration::from_secs(3));
    }
}

fn release_network(
    app: &AppHandle,
    state: &tauri::State<AppState>,
    generation: u64,
    ending_session: bool,
) -> Result<(), String> {
    use std::sync::atomic::Ordering;
    let wait = if ending_session {
        Duration::from_secs(1)
    } else {
        Duration::from_secs(18)
    };
    let mut operation =
        begin_runtime_operation(state, wait, "disconnect", Duration::from_secs(20))?;
    if state.operation_generation.load(Ordering::Acquire) != generation
        || !state.stop_requested.load(Ordering::Acquire)
    {
        return Err("OPERATION_CANCELLED: запрос отключения уже заменён.".into());
    }
    operation.stage("stopping")?;
    let reason = if ending_session {
        "session_end"
    } else {
        "user_disconnect"
    };
    stop_managed_or_starting_runtime(app, state, true, reason)?;
    restore_saved_proxy_state(app, state, reason)?;
    cleanup_tun_routes_for_app(app, TUN_INTERFACE_NAME, &[])?;
    let _ = cleanup_runtime_config_files(app);

    if let Ok(mut guard) = state.connected.lock() {
        *guard = false;
    }

    if let Ok(mut guard) = state.active_server_label.lock() {
        *guard = None;
    }

    if !ending_session {
        let _ = append_runtime_event(app, "Xray runtime остановлен пользователем.");
        let _ = app.emit("vkarmani://native-disconnect", "idle");
        refresh_tray_menu(app);
        finish_network_cleanup(state, generation)?;
    }
    operation.commit();
    Ok(())
}

#[tauri::command]
pub(crate) fn cache_profile_sync(
    profile_count: usize,
    source: String,
    state: tauri::State<AppState>,
    app: AppHandle,
) {
    if let Ok(mut guard) = state.profile_count.lock() {
        *guard = profile_count;
    }

    if let Ok(mut guard) = state.last_sync_source.lock() {
        *guard = Some(source.clone());
    }

    let _ = append_interface_event(
        &app,
        &format!("Кэш профиля обновлён. Профилей: {profile_count} | источник: {source}"),
    );
}

#[tauri::command]
pub(crate) fn request_show(app: AppHandle) {
    let _ = append_interface_event(&app, "Окно приложения раскрыто пользователем.");
    reveal_main_window(&app);
}

#[tauri::command]
pub(crate) fn window_minimize(window: tauri::WebviewWindow, app: AppHandle) -> Result<(), String> {
    let _ = append_interface_event(&app, "Главное окно свёрнуто.");
    window
        .minimize()
        .map_err(|error| format!("Не удалось свернуть окно: {error}"))
}

#[tauri::command]
pub(crate) fn window_toggle_maximize(
    window: tauri::WebviewWindow,
    app: AppHandle,
) -> Result<(), String> {
    let is_maximized = window
        .is_maximized()
        .map_err(|error| format!("Не удалось прочитать состояние окна: {error}"))?;

    if is_maximized {
        let _ = append_interface_event(&app, "Главное окно восстановлено из максимального режима.");
        window
            .unmaximize()
            .map_err(|error| format!("Не удалось восстановить окно: {error}"))
    } else {
        let _ = append_interface_event(&app, "Главное окно развернуто на весь экран.");
        window
            .maximize()
            .map_err(|error| format!("Не удалось развернуть окно: {error}"))
    }
}

#[tauri::command]
pub(crate) fn window_close(window: tauri::WebviewWindow, app: AppHandle) -> Result<(), String> {
    let _ = append_interface_event(&app, "Главное окно закрыто.");
    window
        .close()
        .map_err(|error| format!("Не удалось закрыть окно: {error}"))
}

#[tauri::command]
pub(crate) fn window_hide(window: tauri::WebviewWindow, app: AppHandle) -> Result<(), String> {
    let _ = append_interface_event(&app, "Главное окно скрыто в трей.");
    window
        .hide()
        .map_err(|error| format!("Не удалось скрыть окно: {error}"))
}

fn validate_external_url(raw_url: &str) -> Result<String, String> {
    let parsed =
        reqwest::Url::parse(raw_url).map_err(|_| "Некорректная внешняя ссылка.".to_string())?;

    if parsed.scheme() != "https" {
        return Err("Открывать можно только HTTPS-ссылки.".to_string());
    }

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("Внешние ссылки с userinfo запрещены.".to_string());
    }

    let host = parsed
        .host_str()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let allowed = matches!(
        host.as_str(),
        "t.me" | "telegram.me" | "vkarmani.com" | "www.vkarmani.com"
    );

    if !allowed {
        return Err(
            "Эта внешняя ссылка не входит в список разрешённых VKarmani-ссылок.".to_string(),
        );
    }

    Ok(parsed.to_string())
}

fn open_external_url_blocking(url: String) -> Result<(), String> {
    let safe_url = validate_external_url(&url)?;

    #[cfg(target_os = "windows")]
    {
        use windows_sys::Win32::UI::Shell::ShellExecuteW;
        let verb: Vec<u16> = "open".encode_utf16().chain(Some(0)).collect();
        let target: Vec<u16> = safe_url.encode_utf16().chain(Some(0)).collect();
        // One URL document argument, no command interpreter or parameter expansion.
        let result = unsafe {
            ShellExecuteW(
                null_mut(),
                verb.as_ptr(),
                target.as_ptr(),
                null(),
                null(),
                1,
            )
        } as isize;
        if result <= 32 {
            return Err(format!("Не удалось открыть браузер: ShellExecute {result}"));
        }
        return Ok(());
    }

    #[cfg(target_os = "macos")]
    {
        Command::new("open")
            .arg(safe_url.as_str())
            .spawn()
            .map_err(|error| format!("Не удалось открыть ссылку в браузере: {error}"))?;
        return Ok(());
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        Command::new("xdg-open")
            .arg(safe_url.as_str())
            .spawn()
            .map_err(|error| format!("Не удалось открыть ссылку в браузере: {error}"))?;
        return Ok(());
    }

    #[allow(unreachable_code)]
    Err("Открытие внешних ссылок не поддерживается на этой платформе.".to_string())
}

#[tauri::command]
pub(crate) async fn open_external_url(url: String) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || open_external_url_blocking(url))
        .await
        .map_err(|error| format!("Открытие внешней ссылки было прервано: {error}"))?
}

fn ensure_admin_launch_blocking(app: AppHandle) -> Result<bool, String> {
    #[cfg(all(not(debug_assertions), target_os = "windows"))]
    {
        if is_process_elevated()? {
            return Ok(false);
        }

        let executable = std::env::current_exe()
            .map_err(|error| format!("Не удалось определить путь к приложению: {error}"))?;

        let args = std::env::args()
            .skip(1)
            .map(|item| ps_quote(&item))
            .collect::<Vec<_>>();
        let args_block = if args.is_empty() {
            String::new()
        } else {
            format!(" -ArgumentList @('{}')", args.join("','"))
        };

        let script = format!(
            "Start-Process -FilePath '{}'{} -Verb RunAs",
            ps_quote(&executable.to_string_lossy()),
            args_block
        );

        run_powershell(&script)?;
        cleanup_application(&app, "admin_relaunch");
        app.exit(0);
        Ok(true)
    }

    #[cfg(not(all(not(debug_assertions), target_os = "windows")))]
    {
        let _ = app;
        Ok(false)
    }
}

#[tauri::command]
pub(crate) async fn ensure_admin_launch(app: AppHandle) -> Result<bool, String> {
    tauri::async_runtime::spawn_blocking(move || ensure_admin_launch_blocking(app))
        .await
        .map_err(|error| format!("Проверка запуска от администратора была прервана: {error}"))?
}

fn set_launch_on_startup_blocking(enabled: bool, app: AppHandle) -> Result<bool, String> {
    #[cfg(all(target_os = "windows", not(debug_assertions)))]
    {
        let executable = std::env::current_exe()
            .map_err(|error| format!("Не удалось определить путь к приложению: {error}"))?;
        let executable = format!("\"{}\"", executable.to_string_lossy());
        let run_key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";

        if enabled {
            let mut command = Command::new(system_program("reg")?);
            command.args([
                "add",
                run_key,
                "/v",
                STARTUP_REGISTRY_VALUE,
                "/t",
                "REG_SZ",
                "/d",
                &executable,
                "/f",
            ]);
            run_command_with_timeout(command, Duration::from_secs(4), "enable startup")?;
        } else {
            let mut command = Command::new(system_program("reg")?);
            command.args(["delete", run_key, "/v", STARTUP_REGISTRY_VALUE, "/f"]);
            let _ = run_command_with_timeout(command, Duration::from_secs(4), "disable startup");
        }

        let _ = append_interface_event(
            &app,
            if enabled {
                "Автозапуск приложения включён для текущего пользователя."
            } else {
                "Автозапуск приложения отключён для текущего пользователя."
            },
        );
        Ok(enabled)
    }

    #[cfg(any(not(target_os = "windows"), debug_assertions))]
    {
        let _ = (enabled, app);
        Ok(false)
    }
}

#[tauri::command]
pub(crate) async fn set_launch_on_startup(enabled: bool, app: AppHandle) -> Result<bool, String> {
    tauri::async_runtime::spawn_blocking(move || set_launch_on_startup_blocking(enabled, app))
        .await
        .map_err(|error| format!("Изменение автозапуска было прервано: {error}"))?
}
#[tauri::command]
pub(crate) async fn proxy_status() -> Result<ProxyStatus, String> {
    tauri::async_runtime::spawn_blocking(current_proxy_snapshot)
        .await
        .map_err(|error| format!("Проверка Windows proxy была прервана: {error}"))?
}

#[tauri::command]
pub(crate) async fn set_system_proxy(
    enabled: bool,
    expected_config_path: Option<String>,
    expected_runtime_id: Option<String>,
    refresh: Option<bool>,
    app: AppHandle,
) -> Result<ProxyStatus, String> {
    tauri::async_runtime::spawn_blocking(move || {
        set_system_proxy_blocking(
            enabled,
            expected_config_path,
            expected_runtime_id,
            refresh.unwrap_or(false),
            app,
        )
    })
    .await
    .map_err(|error| format!("Изменение Windows proxy было прервано: {error}"))?
}

pub(crate) fn set_system_proxy_blocking(
    enabled: bool,
    expected_config_path: Option<String>,
    expected_runtime_id: Option<String>,
    refresh: bool,
    app: AppHandle,
) -> Result<ProxyStatus, String> {
    let state = app.state::<AppState>();
    let mut _operation_guard =
        acquire_operation_lock(&state, Duration::from_secs(6), "runtime-operation")?;
    if refresh && !enabled {
        return Err("PROXY_RUNTIME_MODE_MISMATCH".into());
    }
    if refresh || expected_config_path.is_some() || expected_runtime_id.is_some() {
        let runtime = state
            .runtime
            .lock()
            .map_err(|_| "Runtime state повреждён")?;
        require_runtime_config_identity(
            runtime.as_ref().map(|runtime| runtime.config_path.as_str()),
            expected_config_path.as_deref().unwrap_or_default(),
        )?;
        if refresh || expected_runtime_id.is_some() {
            require_runtime_config_identity(
                runtime.as_ref().map(traffic_runtime_id).as_deref(),
                expected_runtime_id.as_deref().unwrap_or_default(),
            )?;
        }
    }

    if enabled {
        let mut runtime = state
            .runtime
            .lock()
            .map_err(|_| "Runtime state повреждён")?;
        let runtime = runtime
            .as_mut()
            .ok_or("Сначала запустите runtime, затем включайте системный proxy.")?;
        if runtime.network_mode != "proxy" {
            return Err("PROXY_RUNTIME_MODE_MISMATCH".into());
        }
        crate::listener_owner::require_proxy_runtime_ready(
            &mut runtime.child,
            &[HTTP_PORT, SOCKS_PORT, XRAY_API_PORT],
        )?;
        // Disconnect may cancel while the read-only owner snapshot is queried.
        _operation_guard.stage("configuring-proxy")?;
    }

    let status = if enabled {
        let confirm_runtime = || {
            _operation_guard.check()?;
            connectivity_probe_runtime_identity(
                &state,
                expected_runtime_id.as_deref(),
                &[HTTP_PORT, SOCKS_PORT, XRAY_API_PORT],
            )
            .map(|_| ())
        };
        if refresh {
            let status = refresh_owned_windows_proxy(&app)?;
            confirm_runtime()?;
            _operation_guard.check()?;
            status
        } else {
            enable_owned_windows_proxy(&app, confirm_runtime)?
        }
    } else {
        match restore_saved_proxy_state(&app, &state, "manual_proxy_toggle")? {
            Some(restored) => restored,
            None => current_proxy_snapshot()?,
        }
    };

    let _ = append_runtime_event(
        &app,
        &format!(
            "Windows system proxy {}; ownership journal сохраняет исходные PAC/bypass/autodetect.",
            if enabled {
                "включён"
            } else {
                "проверен после запроса восстановления"
            }
        ),
    );
    refresh_tray_menu(&app);
    _operation_guard.commit();
    Ok(status)
}

#[tauri::command]
pub(crate) async fn repair_runtime_environment(app: AppHandle) -> Result<RuntimeStatus, String> {
    tauri::async_runtime::spawn_blocking(move || repair_runtime_environment_blocking(app))
        .await
        .map_err(|error| format!("Восстановление runtime окружения было прервано: {error}"))?
}

pub(crate) fn repair_runtime_environment_blocking(app: AppHandle) -> Result<RuntimeStatus, String> {
    let state = app.state::<AppState>();
    let generation = state
        .operation_generation
        .load(std::sync::atomic::Ordering::Acquire);
    let mut _operation_guard =
        acquire_operation_lock(&state, Duration::from_secs(6), "runtime-operation")?;

    // A disconnected indicator alone cannot authorize recovery over another owner.
    let is_connected = *state
        .connected
        .lock()
        .map_err(|_| "NETWORK_RUNTIME_UNAVAILABLE")?;
    if state
        .runtime
        .lock()
        .map_err(|_| "NETWORK_RUNTIME_UNAVAILABLE")?
        .is_some()
        || state
            .pending_start_stop
            .lock()
            .map_err(|_| "NETWORK_RUNTIME_UNAVAILABLE")?
            .is_some()
    {
        return Err("PROCESS_STOP_UNCONFIRMED: disconnect the owned runtime first".into());
    }
    if is_connected {
        return Err(
            "Сначала отключите VPN, затем запускайте восстановление runtime окружения.".into(),
        );
    }

    if state
        .starting_runtime
        .lock()
        .map_err(|_| "NETWORK_RUNTIME_UNAVAILABLE")?
        .is_some()
    {
        return Err("PROCESS_STOP_UNCONFIRMED: startup still pending".into());
    }
    restore_saved_proxy_state(&app, &state, "manual_runtime_repair")?;
    cleanup_tun_routes_for_app(&app, TUN_INTERFACE_NAME, &[])?;
    finish_network_cleanup(&state, generation)?;
    let _ = cleanup_runtime_config_files(&app);
    let _ = append_runtime_event(
        &app,
        "Выполнено ручное восстановление runtime окружения: proxy/routes/runtime-config cleanup.",
    );
    refresh_tray_menu(&app);
    _operation_guard.commit();
    drop(_operation_guard);
    Ok(build_runtime_status(&app, state))
}

#[tauri::command]
pub(crate) async fn connectivity_probe(app: AppHandle) -> Result<ConnectivityProbe, String> {
    tauri::async_runtime::spawn_blocking(move || connectivity_probe_blocking(app))
        .await
        .map_err(|error| format!("Проверка маршрута была прервана: {error}"))?
}

pub(crate) fn connectivity_probe_runtime_identity(
    state: &AppState,
    expected: Option<&str>,
    ports: &[u16],
) -> Result<(String, bool), String> {
    let mut runtime = state
        .runtime
        .lock()
        .map_err(|_| "CONNECTIVITY_RUNTIME_STATE_UNAVAILABLE")?;
    let runtime = runtime.as_mut().ok_or("CONNECTIVITY_RUNTIME_UNAVAILABLE")?;
    let identity = traffic_runtime_id(runtime);
    if expected.is_some_and(|expected| expected != identity) {
        return Err("CONNECTIVITY_RUNTIME_SUPERSEDED".into());
    }
    crate::listener_owner::require_proxy_runtime_ready(&mut runtime.child, ports)
        .map_err(|error| format!("CONNECTIVITY_RUNTIME_NOT_READY: {error}"))?;
    Ok((identity, runtime.network_mode == "tun"))
}

pub(crate) fn connectivity_probe_blocking(app: AppHandle) -> Result<ConnectivityProbe, String> {
    let state = app.state::<AppState>();
    let ports = [HTTP_PORT, SOCKS_PORT, XRAY_API_PORT];
    let (identity, tun) = connectivity_probe_runtime_identity(&state, None, &ports)?;
    let checked_at = unix_now_string();
    if tun {
        // Explicit HTTP proxy ingress is a different Xray routing path.
        // A request here would not exercise the Windows app's TUN policy.
        return Ok(unverified_tun_probe(checked_at));
    }
    let http_port_open = tcp_port_open("127.0.0.1", HTTP_PORT, 1200);
    let socks_port_open = tcp_port_open("127.0.0.1", SOCKS_PORT, 1200);

    if !http_port_open {
        connectivity_probe_runtime_identity(&state, Some(&identity), &ports)?;
        return Ok(ConnectivityProbe {
            success: false,
            checked_at,
            http_port_open,
            socks_port_open,
            public_ip: None,
            latency_ms: None,
            packet_loss_pct: None,
            message: format!(
                "HTTP inbound 127.0.0.1:{HTTP_PORT} не отвечает. Сначала запустите runtime."
            ),
        });
    }

    let client = build_http_client(
        Some(&format!("http://127.0.0.1:{HTTP_PORT}")),
        Duration::from_secs(8),
    )?;

    let started = Instant::now();
    let public_ip = fetch_public_ip(&client);
    // Do not hold a runtime/operation lock during HTTP. A restart or disconnect
    // may complete while it is in flight; that response must not publish success.
    connectivity_probe_runtime_identity(&state, Some(&identity), &ports)?;
    let public_ip = public_ip?;

    Ok(ConnectivityProbe {
        success: true,
        checked_at,
        http_port_open,
        socks_port_open,
        public_ip: Some(public_ip),
        latency_ms: Some(started.elapsed().as_millis()),
        packet_loss_pct: None,
        message: "Маршрут через локальный Xray runtime отвечает.".into(),
    })
}

fn unverified_tun_probe(checked_at: String) -> ConnectivityProbe {
    ConnectivityProbe {
        success: false,
        checked_at,
        http_port_open: true,
        socks_port_open: true,
        public_ip: None,
        latency_ms: None,
        packet_loss_pct: None,
        message: "TUN_EGRESS_UNVERIFIED: локальные порты Xray готовы, трафик приложений через TUN не проверен.".into(),
    }
}

#[test]
fn owned_listeners_do_not_publish_tun_egress_or_a_public_ip() {
    let probe = unverified_tun_probe("test".into());
    assert!(probe.http_port_open && probe.socks_port_open);
    assert!(!probe.success);
    assert_eq!(probe.public_ip, None);
    assert_eq!(probe.latency_ms, None);
}

pub(crate) fn server_ping_blocking(
    host: String,
    port: u16,
    permit: std::sync::Arc<PingPermit>,
) -> Result<ConnectivityProbe, String> {
    let normalized_host = normalize_socket_host(&host);
    if normalized_host.is_empty() || port == 0 {
        return Err("PING_INVALID_ENDPOINT".into());
    }
    let mut addresses = resolve_with_ping_permit(&normalized_host, port, Some(permit.clone()))?;
    addresses.sort_by_key(|address| !address.is_ipv4());
    addresses.dedup();
    addresses.truncate(16);
    let mut count = 0u8;
    let mut total = 0u128;
    let mut path = None;
    let mut failure = String::new();
    for _ in 0..3 {
        let deadline = Instant::now() + Duration::from_millis(850);
        let mut best: Option<ProbePath> = None;
        for address in &addresses {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            match direct_tcp_probe(*address, remaining.min(Duration::from_millis(350))) {
                Ok(measured) => {
                    if best
                        .as_ref()
                        .map_or(true, |old| measured.elapsed_micros < old.elapsed_micros)
                    {
                        best = Some(measured);
                    }
                }
                Err(error) => failure = error,
            }
        }
        if let Some(measured) = best {
            count += 1;
            total += measured.elapsed_micros;
            path = Some(measured);
        }
    }
    let message = if let Some(path) = path {
        format!("direct TCP; interface={}; source={}; destination={}; successful={count}/3; failures={}; meanMicros={}; packetLoss=unmeasured",path.interface_index,path.source_ip,path.destination_ip,3-count,total/u128::from(count))
    } else {
        format!("direct TCP unavailable; successful=0/3; failures=3; reason={failure}; packetLoss=unmeasured")
    };
    Ok(ConnectivityProbe {
        success: count > 0,
        checked_at: unix_now_string(),
        http_port_open: false,
        socks_port_open: false,
        public_ip: None,
        latency_ms: (count > 0).then(|| (total / u128::from(count)).div_ceil(1000)),
        packet_loss_pct: None,
        message,
    })
}

static PING_IN_FLIGHT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
pub(crate) struct PingPermit;
impl PingPermit {
    fn acquire() -> Result<Self, String> {
        PING_IN_FLIGHT
            .fetch_update(
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
                |count| (count < 4).then_some(count + 1),
            )
            .map(|_| Self)
            .map_err(|_| "PING_BUSY: native ping budget exhausted".into())
    }
}
impl Drop for PingPermit {
    fn drop(&mut self) {
        PING_IN_FLIGHT.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    }
}

#[tauri::command]
pub(crate) async fn server_ping(
    host: String,
    port: u16,
    _app: AppHandle,
) -> Result<ConnectivityProbe, String> {
    let permit = std::sync::Arc::new(PingPermit::acquire()?);
    tauri::async_runtime::spawn_blocking(move || server_ping_blocking(host, port, permit))
        .await
        .map_err(|error| format!("Проверка пинга была прервана: {error}"))?
}

pub(crate) fn query_client_stats(
    integrity: &LaunchIntegrity,
    port: u16,
    owned_tags: &[String; 2],
) -> Result<(u64, u64), String> {
    let mut command = Command::new(integrity.core.as_path());
    command.args([
        "api",
        "statsquery",
        &format!("--server=127.0.0.1:{port}"),
        "-pattern",
        "inbound>>>",
    ]);
    let raw = run_command_with_timeout(
        command,
        Duration::from_millis(1400),
        "xray readonly statsquery",
    )?;
    parse_client_inbound_stats(&raw, owned_tags)
}

#[tauri::command]
pub(crate) async fn traffic_session_start(app: AppHandle) -> Result<u64, String> {
    tauri::async_runtime::spawn_blocking(move || {
        app.state::<AppState>()
            .traffic
            .lock()
            .map_err(|_| "TRAFFIC_LOCK")?
            .start_session()
    })
    .await
    .map_err(|_| "TRAFFIC_SESSION_INTERRUPTED".to_string())?
}

#[tauri::command]
pub(crate) async fn traffic_snapshot(
    app: AppHandle,
    session_id: u64,
) -> Result<TrafficSnapshot, String> {
    tauri::async_runtime::spawn_blocking(move || traffic_snapshot_blocking(app, session_id))
        .await
        .map_err(|error| format!("Traffic task interrupted: {error}"))?
}

pub(crate) fn traffic_snapshot_blocking(
    app: AppHandle,
    session_id: u64,
) -> Result<TrafficSnapshot, String> {
    let state = app.state::<AppState>();
    // Serialize bounded queries without blocking runtime/operation ownership locks.
    let mut totals = state.traffic.try_lock().map_err(|_| "TRAFFIC_BUSY")?;
    let (runtime_id, mode, integrity, inbound_tags) = {
        let mut runtime = state.runtime.lock().map_err(|_| "TRAFFIC_RUNTIME_LOCK")?;
        let item = runtime.as_mut().ok_or("TRAFFIC_NO_RUNTIME")?;
        if !matches!(item.child.try_wait(), Ok(None)) {
            return Err("TRAFFIC_RUNTIME_EXITED".into());
        }
        if item.network_mode == "proxy" {
            crate::listener_owner::require_proxy_runtime_ready(&mut item.child, &[XRAY_API_PORT])?;
        }
        (
            traffic_runtime_id(item),
            item.network_mode.clone(),
            item.child.integrity_lease(),
            item.traffic_inbound_tags.clone(),
        )
    };
    let measured = if mode == "tun" {
        tun_counters(TUN_INTERFACE_NAME)
    } else {
        integrity
            .ok_or("TRAFFIC_NO_INTEGRITY".into())
            .and_then(|lease| query_client_stats(&lease, XRAY_API_PORT, &inbound_tags))
            .map(|(received, sent)| (runtime_id.clone(), received, sent))
    };
    let mut runtime = state.runtime.lock().map_err(|_| "TRAFFIC_RUNTIME_LOCK")?;
    if runtime
        .as_ref()
        .map_or(true, |item| traffic_runtime_id(item) != runtime_id)
    {
        return Err("TRAFFIC_STALE_RUNTIME".into());
    }
    if !matches!(
        runtime.as_mut().expect("checked runtime").child.try_wait(),
        Ok(None)
    ) {
        return Err("TRAFFIC_RUNTIME_EXITED".into());
    }
    if mode == "proxy" {
        crate::listener_owner::require_proxy_runtime_ready(
            &mut runtime.as_mut().expect("checked runtime").child,
            &[XRAY_API_PORT],
        )?;
    }
    let source = if mode == "tun" {
        "windows-tun-adapter"
    } else {
        "xray-stats"
    };
    match measured {
        Ok((key, received, sent)) => {
            let (received, sent) = totals.record(
                session_id,
                format!("{source}:{runtime_id}:{key}"),
                received,
                sent,
            )?;
            Ok(TrafficSnapshot {
                baseline_changed: totals.baseline_changed,
                received_bytes: received,
                sent_bytes: sent,
                checked_at: unix_now_string(),
                source: source.into(),
                runtime_id,
                session_id,
                unavailable_reason: None,
            })
        }
        Err(reason) => Ok(TrafficSnapshot {
            baseline_changed: true,
            received_bytes: 0,
            sent_bytes: 0,
            checked_at: unix_now_string(),
            source: "unavailable".into(),
            runtime_id,
            session_id,
            unavailable_reason: Some(reason),
        }),
    }
}

#[cfg(target_os = "windows")]
pub(crate) fn parse_wmic_process_list(raw: &str) -> Vec<RunningAppInfo> {
    raw.lines()
        .skip(1)
        .filter_map(|line| {
            let parts = split_csv_line(line);
            let [_, path, name, pid] = parts.as_slice() else {
                return None;
            };
            let pid = pid.parse::<u32>().ok()?;
            if pid == 0 || !name.to_ascii_lowercase().ends_with(".exe") {
                return None;
            }
            Some(RunningAppInfo {
                pid,
                name: name.clone(),
                path: (!path.is_empty()).then(|| path.clone()),
                title: None,
            })
        })
        .collect()
}

#[cfg(target_os = "windows")]
pub(crate) fn split_csv_line(line: &str) -> Vec<String> {
    let mut values = Vec::new();
    let mut current = String::new();
    let mut quoted = false;
    let mut closed = false;
    let mut chars = line.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '"' if quoted && chars.peek() == Some(&'"') => {
                current.push('"');
                let _ = chars.next();
            }
            '"' if quoted => {
                quoted = false;
                closed = true;
            }
            '"' if !closed && current.trim().is_empty() => quoted = true,
            '"' => return Vec::new(),
            ',' if !quoted => {
                values.push(current.trim().to_string());
                current.clear();
                closed = false;
            }
            _ if closed && !ch.is_whitespace() => return Vec::new(),
            _ => current.push(ch),
        }
    }
    if quoted {
        return Vec::new();
    }
    values.push(current.trim().to_string());
    values
}

#[cfg(target_os = "windows")]
pub(crate) fn parse_tasklist_process_list(raw: &str) -> Vec<RunningAppInfo> {
    raw.lines()
        .filter_map(|line| {
            let parts = split_csv_line(line);
            let name = parts.first()?.trim().to_string();
            let pid = parts.get(1)?.trim().parse::<u32>().ok()?;
            if pid == 0 || !name.to_ascii_lowercase().ends_with(".exe") {
                return None;
            }
            Some(RunningAppInfo {
                pid,
                name,
                path: None,
                title: None,
            })
        })
        .collect()
}

#[cfg(target_os = "windows")]
pub(crate) fn parse_powershell_process_list(raw: &str) -> Vec<RunningAppInfo> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }

    let parsed: Value = match serde_json::from_str(trimmed) {
        Ok(value) => value,
        Err(_) => return Vec::new(),
    };

    let rows = match parsed {
        Value::Array(items) => items,
        other @ Value::Object(_) => vec![other],
        _ => Vec::new(),
    };

    rows.into_iter()
        .filter_map(|item| {
            let pid = u32::try_from(item.get("pid")?.as_u64()?).ok()?;
            if pid == 0 {
                return None;
            }
            let name = item
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .trim()
                .to_string();
            if name.is_empty() || !name.to_lowercase().ends_with(".exe") {
                return None;
            }

            let path = item
                .get("path")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(ToString::to_string);
            let title = item
                .get("title")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(ToString::to_string);

            Some(RunningAppInfo {
                pid,
                name,
                path,
                title,
            })
        })
        .collect()
}

#[cfg(target_os = "windows")]
pub(crate) fn dedupe_and_limit_running_apps(
    apps: Vec<RunningAppInfo>,
    limit: usize,
) -> Vec<RunningAppInfo> {
    let mut seen = std::collections::HashSet::<String>::new();
    let mut unique = apps
        .into_iter()
        .filter(|app| !app.name.trim().is_empty())
        .filter(|app| {
            let key = app
                .path
                .as_deref()
                .filter(|value| !value.trim().is_empty())
                .map(|value| value.to_lowercase())
                .unwrap_or_else(|| format!("{}:{}", app.name.to_lowercase(), app.pid));
            seen.insert(key)
        })
        .collect::<Vec<_>>();

    unique.sort_by(|left, right| {
        let left_has_path = left
            .path
            .as_ref()
            .map(|value| !value.is_empty())
            .unwrap_or(false);
        let right_has_path = right
            .path
            .as_ref()
            .map(|value| !value.is_empty())
            .unwrap_or(false);
        let left_has_title = left
            .title
            .as_ref()
            .map(|value| !value.is_empty())
            .unwrap_or(false);
        let right_has_title = right
            .title
            .as_ref()
            .map(|value| !value.is_empty())
            .unwrap_or(false);

        right_has_title
            .cmp(&left_has_title)
            .then_with(|| right_has_path.cmp(&left_has_path))
            .then_with(|| left.name.to_lowercase().cmp(&right.name.to_lowercase()))
            .then_with(|| left.pid.cmp(&right.pid))
    });

    unique.truncate(limit);
    unique
}

#[cfg(all(test, target_os = "windows"))]
mod running_app_tests {
    use super::*;

    #[test]
    fn rejects_zero_and_wrapped_pids_in_every_inventory() {
        let ps = r#"[{"pid":0,"name":"Update.exe"},{"pid":4294967297,"name":"Update.exe"},
                     {"pid":41,"name":"Discord.exe"},{"pid":42,"name":"updater.node"}]"#;
        let wmic = "Node,ExecutablePath,Name,ProcessId\nA,,Update.exe,0\nA,,Update.exe,4294967297\nA,,Discord.exe,41\nA,,updater.node,42";
        let tasklist = "Update.exe,0\nUpdate.exe,4294967297\nDiscord.exe,41\nupdater.node,42";
        for rows in [
            parse_powershell_process_list(ps),
            parse_wmic_process_list(wmic),
            parse_tasklist_process_list(tasklist),
        ] {
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].pid, 41);
            assert_eq!(rows[0].name, "Discord.exe");
            assert!(rows[0].path.is_none());
        }
    }

    #[test]
    fn csv_preserves_quoted_names_and_paths_without_guessing_columns() {
        let csv = r#"Node,ExecutablePath,Name,ProcessId
PC,"D:\Тест, Team\Мой, клиент.exe","Мой, клиент.exe","15"
PC,D:\Тест, Team\Update.exe,Update.exe,16
PC,D:\Тест\Update.exe,Update.exe,"17
PC,D:\Тест\Update.exe,Update.exe,18"#;
        let rows = parse_wmic_process_list(csv);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].pid, 15);
        assert_eq!(rows[0].name, "Мой, клиент.exe");
        assert_eq!(
            rows[0].path.as_deref(),
            Some(r"D:\Тест, Team\Мой, клиент.exe")
        );
        assert_eq!(rows[1].pid, 18);
        let names = parse_tasklist_process_list(r#""Мой, клиент.exe","15","Console""#);
        assert_eq!(names[0].name, rows[0].name);
        assert!(names[0].path.is_none());
    }

    #[test]
    fn windows_list_keeps_distinct_updaters_and_discards_duplicate_paths() {
        let apps = parse_powershell_process_list(
            r#"[
            {"pid":1,"name":"Update.exe","path":"D:/Первый/Update.exe"},
            {"pid":2,"name":"Update.exe","path":"d:/первый/update.exe"},
            {"pid":3,"name":"Update.exe","path":"D:/Второй/Update.exe"},
            {"pid":4,"name":"Update.exe"}]"#,
        );
        let rows = dedupe_and_limit_running_apps(apps, 2);
        assert_eq!(rows.iter().map(|app| app.pid).collect::<Vec<_>>(), [1, 3]);
    }
}

#[cfg(target_os = "windows")]
pub(crate) fn list_running_apps_blocking() -> Result<Vec<RunningAppInfo>, String> {
    let powershell_script = r#"
$ErrorActionPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$currentIdentity = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
$currentUser = $currentIdentity
if ($currentIdentity.Contains('\')) { $currentUser = $currentIdentity.Split('\', 2)[1] }
$currentSession = (Get-Process -Id $PID).SessionId
$seen = @{}
$items = New-Object System.Collections.Generic.List[object]
Get-CimInstance Win32_Process | ForEach-Object {
  $name = [string]$_.Name
  $isExe = -not [string]::IsNullOrWhiteSpace($name) -and $name.ToLowerInvariant().EndsWith('.exe')
  if ($isExe) {
    $ownerUser = ''
    try {
      $owner = $_ | Invoke-CimMethod -MethodName GetOwner
      if ($owner -and $owner.User) { $ownerUser = [string]$owner.User }
    } catch {}

    $sameUser = -not [string]::IsNullOrWhiteSpace($ownerUser) -and ($ownerUser -ieq $currentUser)
    $sameSession = $_.SessionId -eq $currentSession
    if ($sameUser -or $sameSession) {
      $path = [string]$_.ExecutablePath
      $title = ''
      try {
        $process = Get-Process -Id $_.ProcessId -ErrorAction Stop
        $title = [string]$process.MainWindowTitle
        if ($sameSession -and [string]::IsNullOrWhiteSpace($path) -and $process.SessionId -eq $currentSession -and $_.CreationDate -is [datetime]) {
          # A PID can be reused. CIM reports creation time to microseconds (10 ticks).
          $ticks = $process.StartTime.ToUniversalTime().Ticks
          if (($ticks - ($ticks % 10)) -eq $_.CreationDate.ToUniversalTime().Ticks) {
            $image = $process.Path
            if (-not $process.HasExited -and [IO.Path]::GetFileName($image) -ieq $name) { $path = $image }
          }
        }
      } catch {}

      $key = "$($_.ProcessId)|$name|$path"
      if (-not $seen.ContainsKey($key)) {
        $seen[$key] = $true
        $items.Add([PSCustomObject]@{
          pid = [UInt32]$_.ProcessId
          name = $name
          path = $path
          title = $title
        }) | Out-Null
      }
    }
  }
}
$items | Sort-Object @{Expression={ if ([string]::IsNullOrWhiteSpace($_.title)) { 1 } else { 0 } }}, name, pid | ConvertTo-Json -Compress -Depth 3
"#;

    let mut powershell = Command::new(system_program("powershell")?);
    powershell.args([
        "-NoProfile",
        "-ExecutionPolicy",
        "Bypass",
        "-Command",
        powershell_script,
    ]);
    if let Ok(raw) = run_command_with_timeout(
        powershell,
        Duration::from_secs(7),
        "powershell user process list",
    ) {
        let apps = parse_powershell_process_list(&raw);
        if !apps.is_empty() {
            return Ok(dedupe_and_limit_running_apps(apps, 200));
        }
    }

    let mut wmic = Command::new(system_program("wmic")?);
    wmic.args([
        "process",
        "where",
        "ExecutablePath is not null",
        "get",
        "ProcessId,Name,ExecutablePath",
        "/FORMAT:CSV",
    ]);
    let raw = run_command_with_timeout(wmic, Duration::from_secs(5), "wmic process list");

    if let Ok(value) = raw {
        if value.contains("ExecutablePath") {
            let apps = parse_wmic_process_list(&value);
            if !apps.is_empty() {
                return Ok(dedupe_and_limit_running_apps(apps, 200));
            }
        }
    }

    let mut tasklist = Command::new(system_program("tasklist")?);
    tasklist.args(["/FO", "CSV", "/NH"]);
    let fallback =
        run_command_with_timeout(tasklist, Duration::from_secs(4), "tasklist process list")?;
    let apps = parse_tasklist_process_list(&fallback);

    Ok(dedupe_and_limit_running_apps(apps, 200))
}

#[cfg(target_os = "windows")]
#[tauri::command]
pub(crate) async fn list_running_apps() -> Result<Vec<RunningAppInfo>, String> {
    tauri::async_runtime::spawn_blocking(list_running_apps_blocking)
        .await
        .map_err(|error| format!("Получение списка приложений было прервано: {error}"))?
}

#[cfg(not(target_os = "windows"))]
#[tauri::command]
pub(crate) async fn list_running_apps() -> Result<Vec<RunningAppInfo>, String> {
    Ok(Vec::new())
}

pub(crate) fn read_xray_version(app: &AppHandle) -> (String, Option<String>) {
    let Some(core_path) = resolve_core_path(app) else {
        return ("Не найден".to_string(), None);
    };

    let core_path_string = core_path.to_string_lossy().to_string();

    if let Err(error) = validate_core_path(&core_path) {
        return (
            format!("Файл Xray повреждён: {error}"),
            Some(core_path_string),
        );
    }

    let integrity = match prepare_core_launch(&core_path, None) {
        Ok(value) => value,
        Err(error) => return (format!("Core integrity: {error}"), Some(core_path_string)),
    };
    let core_path = &integrity.core;
    let mut command = Command::new(core_path);
    command.arg("version");
    command.stdin(Stdio::null());
    hide_child_console(&mut command);

    match run_command_with_timeout(command, Duration::from_secs(4), "xray version") {
        Ok(raw_output) => {
            let first_line = raw_output
                .lines()
                .map(str::trim)
                .find(|line| !line.is_empty())
                .unwrap_or("Версия не определена")
                .to_string();
            (first_line, Some(core_path_string))
        }
        Err(error) => {
            let friendly = if error.contains("os error 193")
                || error.contains("%1 is not a valid Win32 application")
            {
                "Ошибка запуска Xray: файл не запускается как Windows x64-приложение (os error 193). Запустите START_VKarmani.bat — он проверит и восстановит core.".to_string()
            } else {
                format!("Не удалось запустить Xray-core: {error}")
            };
            (friendly, Some(core_path_string))
        }
    }
}
#[cfg(target_os = "windows")]
pub(crate) fn read_windows_registry_value(key: &str, value_name: &str) -> Option<String> {
    let mut command = Command::new(system_program("reg").ok()?);
    command.args(["query", key, "/v", value_name]);
    run_command_with_timeout(
        command,
        Duration::from_secs(4),
        &format!("reg query {value_name}"),
    )
    .ok()
    .and_then(|raw| parse_reg_value(&raw, value_name))
    .map(|value| value.trim().to_string())
    .filter(|value| !value.is_empty())
}

#[cfg(target_os = "windows")]
pub(crate) fn parse_reg_value(raw: &str, value_name: &str) -> Option<String> {
    raw.lines()
        .map(str::trim)
        .find(|line| line.split_whitespace().next() == Some(value_name))
        .and_then(|line| {
            for kind in ["REG_DWORD", "REG_SZ", "REG_EXPAND_SZ"] {
                if let Some(index) = line.find(kind) {
                    return Some(line[index + kind.len()..].trim().to_string());
                }
            }
            None
        })
}

#[cfg(target_os = "windows")]
fn parse_windows_registry_dword(value: &str) -> Option<u32> {
    let trimmed = value.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        return u32::from_str_radix(hex, 16).ok();
    }
    trimmed.parse::<u32>().ok()
}

#[cfg(target_os = "windows")]
fn ipv6_globally_disabled(value: Option<u32>) -> bool {
    // Microsoft DisabledComponents bits 0 and 4 disable all tunnel and
    // non-tunnel IPv6 respectively. Route admission also verifies live state.
    value.is_some_and(|mask| mask & 0x11 == 0x11)
}

#[cfg(all(test, target_os = "windows"))]
#[test]
fn only_explicit_global_ipv6_disable_allows_omitting_the_guard() {
    for value in [
        None,
        Some(0),
        Some(0x01),
        Some(0x10),
        Some(0x20),
        Some(0xaf),
    ] {
        assert!(!ipv6_globally_disabled(value));
    }
    assert!(ipv6_globally_disabled(Some(0x11)));
    assert!(ipv6_globally_disabled(Some(0xff)));
}

#[cfg(target_os = "windows")]
fn normalize_windows_product_name(
    product_name: &str,
    edition_id: Option<&str>,
    build_number: Option<u32>,
) -> String {
    let product = product_name.trim();
    let edition = edition_id
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(|value| match value.to_ascii_lowercase().as_str() {
            "professional" => "Pro".to_string(),
            "enterprise" => "Enterprise".to_string(),
            "education" => "Education".to_string(),
            "core" => "Home".to_string(),
            other => other.to_string(),
        });

    // На Windows 11 реестр часто продолжает отдавать ProductName = "Windows 10 ..."
    // ради совместимости. Определяем поколение по build >= 22000 и не показываем
    // пользователю неверный Windows 10.
    if build_number.unwrap_or_default() >= 22000 {
        if product.to_ascii_lowercase().contains("windows 11") {
            return product.to_string();
        }

        if let Some(edition) = edition {
            return format!("Windows 11 {edition}");
        }

        return product.replacen("Windows 10", "Windows 11", 1);
    }

    if product.is_empty() {
        edition
            .map(|value| format!("Windows {value}"))
            .unwrap_or_else(|| "Windows".to_string())
    } else {
        product.to_string()
    }
}

#[cfg(target_os = "windows")]
pub(crate) fn windows_device_info() -> (String, String, String, String, String, String) {
    let current_version_key = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion";
    let hwid = read_windows_registry_value(r"HKLM\SOFTWARE\Microsoft\Cryptography", "MachineGuid")
        .unwrap_or_else(|| "—".to_string());
    let product_name_raw = read_windows_registry_value(current_version_key, "ProductName")
        .unwrap_or_else(|| "Windows".to_string());
    let edition_id = read_windows_registry_value(current_version_key, "EditionID");
    let display_version = read_windows_registry_value(current_version_key, "DisplayVersion")
        .or_else(|| read_windows_registry_value(current_version_key, "ReleaseId"))
        .unwrap_or_else(|| "—".to_string());
    let build_base = read_windows_registry_value(current_version_key, "CurrentBuildNumber")
        .or_else(|| read_windows_registry_value(current_version_key, "CurrentBuild"))
        .unwrap_or_else(|| "—".to_string());
    let build_number = build_base.parse::<u32>().ok();
    let ubr = read_windows_registry_value(current_version_key, "UBR")
        .and_then(|value| parse_windows_registry_dword(&value));
    let build = match (build_base.as_str(), ubr) {
        ("—", _) => "—".to_string(),
        (base, Some(ubr)) => format!("{base}.{ubr}"),
        (base, None) => base.to_string(),
    };
    let product_name =
        normalize_windows_product_name(&product_name_raw, edition_id.as_deref(), build_number);
    let architecture = std::env::var("PROCESSOR_ARCHITECTURE")
        .or_else(|_| std::env::var("PROCESSOR_ARCHITEW6432"))
        .unwrap_or_else(|_| std::env::consts::ARCH.to_string());
    let device_name = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "—".to_string());

    (
        hwid,
        product_name,
        display_version,
        build,
        architecture,
        device_name,
    )
}
#[cfg(not(target_os = "windows"))]
pub(crate) fn windows_device_info() -> (String, String, String, String, String, String) {
    (
        "—".to_string(),
        std::env::consts::OS.to_string(),
        "—".to_string(),
        "—".to_string(),
        std::env::consts::ARCH.to_string(),
        std::env::var("HOSTNAME").unwrap_or_else(|_| "—".to_string()),
    )
}

fn native_app_info_blocking(app: AppHandle) -> NativeAppInfo {
    let (xray_version, core_path) = read_xray_version(&app);
    let (_, os_name, os_version, os_build, os_architecture, device_name) = windows_device_info();

    NativeAppInfo {
        app_version: env!("CARGO_PKG_VERSION").to_string(),
        xray_version,
        hwid: current_remnawave_hwid(),
        os_name,
        os_version,
        os_build,
        os_architecture,
        device_name,
        core_path,
    }
}

#[tauri::command]
pub(crate) async fn native_app_info(app: AppHandle) -> Result<NativeAppInfo, String> {
    tauri::async_runtime::spawn_blocking(move || native_app_info_blocking(app))
        .await
        .map_err(|error| format!("Получение информации о приложении было прервано: {error}"))
}

#[cfg(target_os = "windows")]
fn pick_executable_path_blocking() -> Result<Option<String>, String> {
    let script = r#"
Add-Type -AssemblyName System.Windows.Forms
$dialog = New-Object System.Windows.Forms.OpenFileDialog
$dialog.Title = 'Выберите приложение для TUN'
$dialog.Filter = 'Windows applications (*.exe)|*.exe|All files (*.*)|*.*'
$dialog.Multiselect = $false
if ($dialog.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
  $dialog.FileName
}
"#;

    let mut command = Command::new(system_program("powershell")?);
    command.args(["-NoProfile", "-STA", "-Command", script]);
    hide_child_console(&mut command);

    let output = command
        .output()
        .map_err(|error| format!("Не удалось открыть выбор приложения: {error}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        return Err(if stderr.is_empty() { stdout } else { stderr });
    }

    let value = String::from_utf8_lossy(&output.stdout).trim().to_string();
    Ok(if value.is_empty() { None } else { Some(value) })
}

#[cfg(target_os = "windows")]
#[tauri::command]
pub(crate) async fn pick_executable_path() -> Result<Option<String>, String> {
    tauri::async_runtime::spawn_blocking(pick_executable_path_blocking)
        .await
        .map_err(|error| format!("Выбор приложения был прерван: {error}"))?
}

#[cfg(not(target_os = "windows"))]
#[tauri::command]
pub(crate) async fn pick_executable_path() -> Result<Option<String>, String> {
    Ok(None)
}
#[tauri::command]
pub(crate) fn restart_application(app: AppHandle) -> Result<(), String> {
    let state = app.state::<AppState>();
    crate::restart_lifecycle::restart_after_owned_cleanup(
        &state.restart_requested,
        || request_disconnect_blocking(app.clone()).map(|_| ()),
        || app.request_restart(),
    )
}

fn read_runtime_log_blocking(app: AppHandle, lines: Option<usize>) -> Result<Vec<String>, String> {
    tail_runtime_log(&app, lines.unwrap_or(20).clamp(1, 200))
}

#[tauri::command]
pub(crate) async fn read_runtime_log(
    app: AppHandle,
    lines: Option<usize>,
) -> Result<Vec<String>, String> {
    tauri::async_runtime::spawn_blocking(move || read_runtime_log_blocking(app, lines))
        .await
        .map_err(|error| format!("Чтение runtime-лога было прервано: {error}"))?
}

#[cfg(test)]
mod ping_budget_tests {
    use super::*;
    #[test]
    fn renderer_cancellation_cannot_accumulate_unbounded_native_ping_tasks() {
        let mut permits = (0..4)
            .map(|_| std::sync::Arc::new(PingPermit::acquire().unwrap()))
            .collect::<Vec<_>>();
        assert!(PingPermit::acquire().is_err());
        // A DNS worker can outlive the caller's timeout. The fourth slot
        // belongs to the worker until it finishes, even if the caller leaves.
        let resolver = permits.last().unwrap().clone();
        drop(permits.pop());
        assert!(PingPermit::acquire().is_err());
        drop(resolver);
        let replacement = PingPermit::acquire().unwrap();
        assert!(PingPermit::acquire().is_err());
        drop(replacement);
        drop(permits);
        let permit = PingPermit::acquire().unwrap();
        drop(permit);
        assert_eq!(PING_IN_FLIGHT.load(std::sync::atomic::Ordering::Acquire), 0);
    }
}

#[cfg(test)]
mod connectivity_runtime_tests {
    use super::*;
    #[test]
    fn absent_runtime_refuses_probe_before_any_network_request() {
        assert_eq!(
            connectivity_probe_runtime_identity(&AppState::default(), None, &[HTTP_PORT])
                .unwrap_err(),
            "CONNECTIVITY_RUNTIME_UNAVAILABLE"
        );
    }
    #[test]
    fn unreadable_runtime_state_is_not_treated_as_an_owned_proxy() {
        let state = AppState::default();
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = state.runtime.lock().unwrap();
            panic!("synthetic poisoned state");
        }));
        assert_eq!(
            connectivity_probe_runtime_identity(&state, None, &[HTTP_PORT]).unwrap_err(),
            "CONNECTIVITY_RUNTIME_STATE_UNAVAILABLE"
        );
    }
}
