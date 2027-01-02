pub mod collectors;
pub mod commands;
pub mod engine;
pub mod models;

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use tauri::menu::{MenuBuilder, MenuItemBuilder};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{Emitter, Manager, RunEvent, WindowEvent};

use crate::commands::{now_ms, AppState};
use crate::engine::TelemetryEngine;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let app_state = Arc::new(AppState::new_live());
    let state_for_setup = app_state.clone();
    let state_for_win = app_state.clone();
    let state_for_exit = app_state.clone();

    let app = tauri::Builder::default()
        .manage(app_state.clone())
        .on_window_event(move |window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                let can_hide = state_for_win.tray_available.load(Ordering::Relaxed)
                    && state_for_win.minimize_to_tray.load(Ordering::Relaxed);
                if can_hide {
                    api.prevent_close();
                    let _ = window.hide();
                } else {
                    state_for_win.shield.restore_dns_on_exit_sync();
                }
            }
        })
        .setup(move |app| {
            // Configure native System Tray icon & quick menu (Windows & Linux)
            let item_show = MenuItemBuilder::with_id("tray_show", "Abrir NetPulse").build(app)?;
            let item_pause =
                MenuItemBuilder::with_id("tray_pause", "Pausar / Reanudar monitoreo")
                    .build(app)?;
            let item_quit =
                MenuItemBuilder::with_id("tray_quit", "Salir de NetPulse").build(app)?;
            let tray_menu = MenuBuilder::new(app)
                .items(&[&item_show, &item_pause, &item_quit])
                .build()?;

            let shield_for_menu = state_for_setup.shield.clone();
            let mut tray_builder = TrayIconBuilder::with_id("netpulse-tray")
                .tooltip("NetPulse — Live Network Map")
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
            let tray_ok = tray_builder.build(app).is_ok();
            state_for_setup
                .tray_available
                .store(tray_ok, Ordering::Relaxed);

            // Spawn Ctrl+C signal guard so terminal termination (`sudo netpulse` on Linux) restores DNS cleanly
            #[cfg(target_os = "linux")]
            {
                let shield_sig = state_for_setup.shield.clone();
                let handle_sig = app.handle().clone();
                tauri::async_runtime::spawn(async move {
                    if tokio::signal::ctrl_c().await.is_ok() {
                        shield_sig.restore_dns_on_exit_sync();
                        handle_sig.exit(0);
                    }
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
                // Notify frontend once real elevated/GeoIP status is ready (fixes startup race)
                let _ = handle.emit("netpulse://engine-status", &initial_status);

                let engine = Arc::new(Mutex::new(engine));
                let mut interval = tokio::time::interval(std::time::Duration::from_secs(1));

                loop {
                    interval.tick().await;
                    let policies = state.app_policies.read().await.clone();
                    let blocked = state.blocked_ips.read().await.clone();
                    let ts = now_ms();
                    let eng_ref = engine.clone();

                    // Run synchronous OS socket /proc and Win32 sampling on Tokio's blocking pool
                    let tick_result = tokio::task::spawn_blocking(move || {
                        let mut guard = eng_ref
                            .lock()
                            .map_err(|_| "TelemetryEngine mutex poisoned".to_string())?;
                        Ok::<_, String>(guard.sample_tick(ts, &policies, &blocked))
                    })
                    .await;

                    if let Ok(Ok((snapshot, alerts))) = tick_result {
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
            commands::get_app_settings,
            commands::set_minimize_to_tray,
        ])
        .build(tauri::generate_context!())
        .expect("error while building NetPulse Tauri application");

    app.run(move |_app_handle, event| {
        if let RunEvent::Exit = event {
            state_for_exit.shield.restore_dns_on_exit_sync();
        }
    });
}
