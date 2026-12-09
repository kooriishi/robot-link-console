mod commands;
mod desktop;
mod model;
mod ssh;
mod state;
mod tools;
mod wired;

use state::AppState;
use tauri::Manager;

pub fn askpass_main(socket: &str) -> ! {
    ssh::askpass_main(socket)
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .setup(|app| {
            let state = AppState::new().map_err(std::io::Error::other)?;
            // Host-key pins used to be stored per address; they now belong to the device.
            if let Err(error) = ssh::migrate_pins(&state) {
                eprintln!("RoboLink: 迁移主机指纹失败：{error}");
            }
            app.manage(state);
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::get_host_info,
            commands::list_targets,
            commands::save_target,
            commands::delete_target,
            commands::get_host_key_status,
            commands::trust_host_key,
            commands::forget_host_key,
            commands::ssh_connection_ready,
            commands::get_channel_status,
            commands::drop_channel,
            wired::wired_env,
            wired::wired_setup,
            wired::wired_up,
            wired::wired_down,
            wired::wired_remove_profile,
            wired::wired_allow_firewall,
            wired::wired_find,
            wired::wired_prepare,
            wired::link_login,
            wired::robot_net_info,
            wired::robot_set_ipv4,
            wired::wired_ensure,
            commands::set_key_login,
            commands::relocate_target,
            commands::power_action,
            commands::collect_diagnostics,
            commands::get_remote_overview,
            commands::list_services,
            commands::service_action,
            commands::get_remote_network,
            commands::scan_remote_wifi,
            commands::set_remote_wifi_radio,
            commands::start_wifi_connect,
            commands::connect_remote_wifi,
            commands::get_bluetooth_snapshot,
            commands::scan_bluetooth,
            commands::set_bluetooth_power,
            commands::bluetooth_action,
            commands::bluetooth_diagnose,
            commands::get_audio_snapshot,
            commands::set_audio_default,
            commands::set_audio_volume,
            commands::play_test_audio,
            commands::open_ssh_terminal,
            commands::send_terminal_input,
            commands::resize_terminal,
            commands::close_ssh_terminal,
            desktop::check_remote_desktop,
            desktop::install_remote_desktop,
            desktop::start_remote_desktop,
            desktop::stop_remote_desktop,
            tools::stream_start,
            tools::stream_stop,
            tools::remote_list_dir,
            tools::transfer_upload,
            tools::transfer_download,
            tools::run_saved_command,
            tools::forward_start,
            tools::forward_stop,
            tools::forward_list,
            tools::time_status,
            tools::time_sync,
            tools::resource_sample,
            tools::peripherals_report,
            tools::process_list,
            tools::process_signal,
            tools::ros2_overview,
            tools::ros2_topic
        ])
        .run(tauri::generate_context!())
        .expect("启动 RoboLink 桌面程序失败");
}
