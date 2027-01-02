pub mod collectors;
pub mod commands;
pub mod engine;
pub mod models;

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
#[cfg(target_os = "windows")]
use std::sync::OnceLock;
use tauri::menu::{MenuBuilder, MenuItemBuilder};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{Emitter, Manager, RunEvent, WindowEvent};

#[cfg(target_os = "windows")]
use crate::collectors::shield::ShieldManager;
use crate::commands::{now_ms, AppState};
use crate::engine::TelemetryEngine;

#[cfg(target_os = "windows")]
static WINDOWS_SHUTDOWN_SHIELD: OnceLock<Arc<ShieldManager>> = OnceLock::new();

#[cfg(target_os = "windows")]
unsafe extern "system" fn windows_ctrl_handler(ctrl_type: u32) -> windows::Win32::Foundation::BOOL {
    use windows::Win32::System::Console::{
        CTRL_BREAK_EVENT, CTRL_CLOSE_EVENT, CTRL_C_EVENT, CTRL_LOGOFF_EVENT, CTRL_SHUTDOWN_EVENT,
    };
    if matches!(
        ctrl_type,
        CTRL_C_EVENT | CTRL_BREAK_EVENT | CTRL_CLOSE_EVENT | CTRL_LOGOFF_EVENT | CTRL_SHUTDOWN_EVENT
    ) {
        crate::collectors::etw::stop_session_sync();
        if let Some(shield) = WINDOWS_SHUTDOWN_SHIELD.get() {
            shield.restore_dns_on_exit_sync();
        }
    }
    windows::Win32::Foundation::BOOL(0)
}

#[cfg(target_os = "windows")]
fn register_windows_shutdown_hook(shield: Arc<ShieldManager>) {
    let _ = WINDOWS_SHUTDOWN_SHIELD.set(shield);
    unsafe {
        let _ = windows::Win32::System::Console::SetConsoleCtrlHandler(
            Some(windows_ctrl_handler),
            true,
        );
    }
}

/// Issue #23: On vanilla GNOME without AppIndicator extension, `TrayIconBuilder::build()` can succeed
/// even though no StatusNotifierHost is rendering tray icons. Verify D-Bus StatusNotifierWatcher first!
#[cfg(target_os = "linux")]
fn linux_status_notifier_host_registered() -> bool {
    use std::process::Command;

    if let Ok(out) = Command::new("/usr/bin/busctl")
        .args([
            "--user",
            "get-property",
            "org.kde.StatusNotifierWatcher",
            "/StatusNotifierWatcher",
            "org.kde.StatusNotifierWatcher",
            "IsStatusNotifierHostRegistered",
        ])
        .output()
    {
        if out.status.success() {
            return String::from_utf8_lossy(&out.stdout).trim() == "b true";
        }
    }

    if let Ok(out) = Command::new("/usr/bin/gdbus")
        .args([
            "call",
            "--session",
            "--dest",
            "org.kde.StatusNotifierWatcher",
            "--object-path",
            "/StatusNotifierWatcher",
            "--method",
            "org.freedesktop.DBus.Properties.Get",
            "org.kde.StatusNotifierWatcher",
            "IsStatusNotifierHostRegistered",
        ])
        .output()
    {
        if out.status.success() {
            return String::from_utf8_lossy(&out.stdout).contains("true");
        }
    }

    false
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let app_state = Arc::new(AppState::new_live());

    #[cfg(target_os = "windows")]
    register_windows_shutdown_hook(app_state.shield.clone());

    let state_for_setup = app_state.clone();
    let state_for_win = app_state.clone();
    let state_for_exit = app_state.clone();

    let app = tauri::Builder::default()
        // Issue #18: Single-instance lock prevents a second launch from wiping active Shield DNS backup
        // and brings the hidden tray window back to the foreground cleanly!
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            if let Some(win) = app.get_webview_window("main") {
                let _ = win.unminimize();
                let _ = win.show();
                let _ = win.set_focus();
            }
        }))
        .manage(app_state.clone())
        .on_window_event(move |window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                let can_hide = state_for_win.tray_available.load(Ordering::Relaxed)
                    && state_for_win.minimize_to_tray.load(Ordering::Relaxed);
                if can_hide {
                    api.prevent_close();
                    let _ = window.hide();
                } else {
                    crate::collectors::etw::stop_session_sync();
                    state_for_win.shield.restore_dns_on_exit_sync();
                }
            }
        })
        .setup(move |app| {
            // Configure native System Tray icon & quick menu (Windows & Linux)
            let item_show = MenuItemBuilder::with_id("tray_show", "Abrir LumenVein / Open LumenVein").build(app)?;
            let item_pause =
                MenuItemBuilder::with_id("tray_pause", "Pausar / Reanudar — Pause / Resume")
                    .build(app)?;
            let item_quit =
                MenuItemBuilder::with_id("tray_quit", "Salir / Quit LumenVein").build(app)?;
            let tray_menu = MenuBuilder::new(app)
                .items(&[&item_show, &item_pause, &item_quit])
                .build()?;

            let shield_for_menu = state_for_setup.shield.clone();
            let mut tray_builder = TrayIconBuilder::with_id("lumenvein-tray")
                .tooltip("LumenVein — Private Real-Time Network Map")
                .menu(&tray_menu)
                .show_menu_on_left_click(false)
                .on_menu_event(move |app_handle, event| match event.id().as_ref() {
                    "tray_show" => {
                        if let Some(win) = app_handle.get_webview_window("main") {
                            let _ = win.unminimize();
                            let _ = win.show();
                            let _ = win.set_focus();
                        }
                    }
                    "tray_pause" => {
                        let _ = app_handle.emit("netpulse://tray-toggle-pause", ());
                    }
                    "tray_quit" => {
                        crate::collectors::etw::stop_session_sync();
                        shield_for_menu.restore_dns_on_exit_sync();
                        app_handle.exit(0);
                    }
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        if let Some(win) = tray.app_handle().get_webview_window("main") {
                            let _ = win.unminimize();
                            let _ = win.show();
                            let _ = win.set_focus();
                        }
                    }
                });

            if let Some(icon) = app.default_window_icon() {
                tray_builder = tray_builder.icon(icon.clone());
            }
            let built_ok = tray_builder.build(app).is_ok();
            #[cfg(target_os = "linux")]
            let tray_ok = built_ok && linux_status_notifier_host_registered();
            #[cfg(not(target_os = "linux"))]
            let tray_ok = built_ok;

            state_for_setup
                .tray_available
                .store(tray_ok, Ordering::Relaxed);

            // Issue #13: Run Shield crash recovery & local `.txt` blocklist loading asynchronously off main thread
            let shield_init_ref = state_for_setup.shield.clone();
            let handle_for_shield = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                shield_init_ref.run_startup_init(handle_for_shield).await;
            });

            // Issue #2: Handle SIGINT, SIGTERM, AND SIGHUP on Linux so logout/kill/shutdown restores DNS cleanly
            #[cfg(target_os = "linux")]
            {
                let shield_sig = state_for_setup.shield.clone();
                let handle_sig = app.handle().clone();
                tauri::async_runtime::spawn(async move {
                    use tokio::signal::unix::{signal, SignalKind};
                    let mut sigterm = signal(SignalKind::terminate()).ok();
                    let mut sighup = signal(SignalKind::hangup()).ok();
                    tokio::select! {
                        _ = tokio::signal::ctrl_c() => {}
                        _ = async {
                            if let Some(ref mut s) = sigterm {
                                s.recv().await;
                            } else {
                                std::future::pending::<()>().await;
                            }
                        } => {}
                        _ = async {
                            if let Some(ref mut s) = sighup {
                                s.recv().await;
                            } else {
                                std::future::pending::<()>().await;
                            }
                        } => {}
                    }
                    shield_sig.restore_dns_on_exit_sync();
                    handle_sig.exit(0);
                });
            }

            // Spawn 1 Hz TelemetryEngine loop off the main UI thread
            let handle = app.handle().clone();
            let state = state_for_setup.clone();

            tauri::async_runtime::spawn(async move {
                let Ok(engine) = tokio::task::spawn_blocking(TelemetryEngine::new).await else {
                    return;
                };
                let initial_status = engine.engine_status();
                {
                    let mut st = state.engine_status.write().await;
                    *st = initial_status.clone();
                }
                let _ = handle.emit("netpulse://engine-status", &initial_status);

                // Issue #29: Sync BOTH NetPulse_* IP rules AND NetPulse_Block_App_* rules at startup!
                if let Ok(os_rules) = crate::collectors::firewall::list_os_blocked_rules().await {
                    let mut blocked_set = state.blocked_ips.write().await;
                    let mut policies_map = state.app_policies.write().await;
                    let mut known_map = state.known_apps.write().await;
                    for r in os_rules.rules {
                        if r.source != "netpulse" {
                            continue;
                        }
                        if let Some(ref addr_str) = r.remote_addresses {
                            for token in addr_str.split(',') {
                                let clean_ip = token.split('/').next().unwrap_or("").trim();
                                if let Ok(ip) = clean_ip.parse::<std::net::IpAddr>() {
                                    blocked_set.insert(ip.to_string());
                                }
                            }
                        }
                        if let Some(ref prog) = r.program {
                            let trimmed = prog.trim();
                            if !trimmed.is_empty() {
                                let basename = trimmed
                                    .rsplit(['\\', '/'])
                                    .next()
                                    .unwrap_or(trimmed);
                                let app_id = crate::collectors::firewall::canonical_app_id(
                                    basename, trimmed,
                                );
                                policies_map.insert(
                                    app_id.clone(),
                                    crate::models::FirewallPolicy::Block,
                                );
                                known_map.insert(
                                    app_id,
                                    (
                                        trimmed.to_string(),
                                        crate::collectors::types::friendly_app_name(basename),
                                    ),
                                );
                            }
                        }
                    }
                }

                let engine = Arc::new(Mutex::new(engine));
                let mut interval = tokio::time::interval(std::time::Duration::from_secs(1));

                loop {
                    interval.tick().await;
                    let policies = state.app_policies.read().await.clone();
                    let blocked = state.blocked_ips.read().await.clone();
                    let ts = now_ms();
                    let eng_ref = engine.clone();

                    let tick_result = tokio::task::spawn_blocking(move || {
                        let mut guard = eng_ref
                            .lock()
                            .map_err(|_| "TelemetryEngine mutex poisoned".to_string())?;
                        let (snap, alerts) = guard.sample_tick(ts, &policies, &blocked);
                        let status = guard.engine_status();
                        Ok::<_, String>((snap, alerts, status))
                    })
                    .await;

                    if let Ok(Ok((snapshot, alerts, live_status))) = tick_result {
                        {
                            let mut st = state.engine_status.write().await;
                            let changed = st.etw_active != live_status.etw_active
                                || st.warnings.len() != live_status.warnings.len()
                                || st.message != live_status.message;
                            if changed {
                                *st = live_status.clone();
                                let _ = handle.emit("netpulse://engine-status", &live_status);
                            }
                        }
                        {
                            let mut known = state.known_apps.write().await;
                            for a in &snapshot.apps {
                                known.insert(a.id.clone(), (a.exe_path.clone(), a.name.clone()));
                            }
                            if known.len() > 2048 {
                                known.retain(|k, _| snapshot.apps.iter().any(|a| &a.id == k));
                            }
                        }
                        {
                            let mut snap_lock = state.latest_snapshot.write().await;
                            *snap_lock = snapshot.clone();
                        }
                        let _ = handle.emit("netpulse://snapshot", &snapshot);
                        for alert in alerts {
                            let _ = handle.emit("netpulse://alert", &alert);
                        }
                    }
                }
            });

            let _ = app.get_webview_window("main");
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::get_engine_status,
            commands::get_initial_snapshot,
            commands::set_app_firewall_policy,
            commands::set_host_block,
            commands::trigger_lan_scan,
            commands::get_firewall_history,
            commands::clear_firewall_history,
            commands::get_os_blocked_rules,
            commands::remove_os_netpulse_rule,
            commands::get_shield_status,
            commands::set_shield_enabled,
            commands::update_shield_categories,
            commands::add_shield_custom_domain,
            commands::remove_shield_custom_domain,
            commands::reset_shield_stats,
            commands::test_shield_block,
            commands::reload_shield_blocklists,
            commands::restore_system_dns,
            commands::get_app_settings,
            commands::set_minimize_to_tray,
        ])
        .build(tauri::generate_context!())
        .expect("error while building NetPulse Tauri application");

    app.run(move |_app_handle, event| {
        if matches!(event, RunEvent::ExitRequested { .. } | RunEvent::Exit) {
            crate::collectors::etw::stop_session_sync();
            state_for_exit.shield.restore_dns_on_exit_sync();
        }
    });
}
