pub mod collectors;
pub mod commands;
pub mod engine;
pub mod models;

use std::sync::{Arc, Mutex};
use tauri::{Emitter, Manager};

use crate::commands::{now_ms, AppState};
use crate::engine::TelemetryEngine;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let app_state = Arc::new(AppState::new_live());

    tauri::Builder::default()
        .manage(app_state.clone())
        .setup(move |app| {
            let handle = app.handle().clone();
            let state = app_state.clone();

            tauri::async_runtime::spawn(async move {
                // Initialize TelemetryEngine (Win32 /proc / MMDB) off the main UI thread
                let Ok(engine) = tokio::task::spawn_blocking(TelemetryEngine::new).await else {
                    return;
                };
                let initial_status = engine.engine_status();
                {
                    let mut st = state.engine_status.write().await;
                    *st = initial_status;
                }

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
        ])
        .run(tauri::generate_context!())
        .expect("error while running NetPulse Tauri application");
}
