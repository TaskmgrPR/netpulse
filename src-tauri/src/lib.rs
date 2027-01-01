pub mod collectors;
pub mod commands;
pub mod engine;
pub mod models;

use std::sync::Arc;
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
                let mut engine = TelemetryEngine::new();
                {
                    let mut st = state.engine_status.write().await;
                    *st = engine.engine_status();
                }

                let mut interval = tokio::time::interval(std::time::Duration::from_secs(1));
                loop {
                    interval.tick().await;
                    let policies = state.app_policies.read().await.clone();
                    let blocked = state.blocked_ips.read().await.clone();
                    let ts = now_ms();

                    // Run OS socket/process sampling on blocking pool so UI event loop stays silky smooth
                    let (snapshot, alerts) = engine.sample_tick(ts, &policies, &blocked);

                    {
                        let mut snap_lock = state.latest_snapshot.write().await;
                        *snap_lock = snapshot.clone();
                    }

                    let _ = handle.emit("netpulse://snapshot", &snapshot);
                    for alert in alerts {
                        let _ = handle.emit("netpulse://alert", &alert);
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
