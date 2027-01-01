pub mod collectors;
pub mod commands;
pub mod models;

use std::sync::Arc;
use tauri::{Emitter, Manager};

use crate::commands::AppState;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let app_state = Arc::new(AppState::new_stub());

    tauri::Builder::default()
        .manage(app_state.clone())
        .setup(move |app| {
            let handle = app.handle().clone();
            let state = app_state.clone();

            // TODO(Claude): Reemplazar el loop stub por el recolector real de 1 Hz
            // que combina connections.rs + bandwidth.rs (ETW) + lan.rs + geoip.rs
            // y emite `netpulse://snapshot` y `netpulse://alert`.
            tauri::async_runtime::spawn(async move {
                let mut interval = tokio::time::interval(std::time::Duration::from_secs(1));
                loop {
                    interval.tick().await;
                    let status = state.engine_status.read().await.clone();
                    if status.engine_mode != crate::models::EngineMode::Mock {
                        let snapshot = state.latest_snapshot.read().await.clone();
                        let _ = handle.emit("netpulse://snapshot", &snapshot);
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
