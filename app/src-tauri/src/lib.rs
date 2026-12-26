#[cfg(any(all(windows, feature = "desktop"), test))]
mod acrylic;
pub mod acl_grant;
pub mod apply_policy;
pub mod cli_parse;
pub mod core_process;
pub mod core_tun_journal;
pub mod crash_private;
pub mod crypto_io;
#[cfg(all(windows, feature = "desktop"))]
pub mod desktop;
mod diagnostic_detail;
pub mod diagnostics;
pub mod document;
pub mod document_files;
pub mod elevated_protocol;
pub mod elevation_launch;
pub mod error;
pub mod firewall_rule;
pub mod fs_atomic;
pub mod hotkeys;
pub mod install_location;
pub mod installed_handoff;
pub mod installer_files;
pub mod installer_result;
pub mod installer_update;
pub mod lan;
pub mod lifecycle;
pub mod log_context;
pub mod ownership;
pub mod preferences;
pub mod protocol;
pub mod safe_archive;
pub mod safe_log;
pub mod service_protocol;
pub mod service_read_acl;
pub mod service_self_read;
pub mod setup_feedback;
pub mod supervisor;
pub mod transaction;
pub mod transport_diagnostics;
pub mod tray_controls;
pub mod tray_lifecycle;
pub mod tray_native;
pub mod tray_popup;
pub mod tun_diagnostics;
pub mod update_check;
pub mod update_handoff_protocol;
pub mod update_key;
pub mod update_manifest;
#[cfg(any(all(windows, feature = "desktop"), test))]
mod update_store;
pub mod user_store;
pub mod watchdog_control;
pub mod window_geometry;
#[cfg(windows)]
pub mod windows;
pub mod wintun_query;

/// Host addresses permitted in Core `/local/{http,socks}/host` status reports.
/// Actual loopback dialing, WinINet system proxy writes, and update proxy targets
/// MUST still strictly use `127.0.0.1`.
pub fn is_allowed_local_host(host: &str) -> bool {
    matches!(host, "127.0.0.1" | "0.0.0.0")
}
