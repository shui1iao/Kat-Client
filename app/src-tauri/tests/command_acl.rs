//! The authenticated pipe dispatcher is the sole UI command surface. Compare
//! its explicit match arms with the original independent host allow-list.
use std::collections::BTreeSet;

const PIPE: &str = include_str!("../src/native_ui.rs");

fn commands(items: impl IntoIterator<Item = &'static str>) -> BTreeSet<&'static str> {
    let mut commands = BTreeSet::new();
    for item in items {
        let name = item.trim().strip_prefix('"').and_then(|s| s.strip_suffix('"')).unwrap();
        assert!(!name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'));
        assert!(commands.insert(name), "duplicate command {name}");
    }
    commands
}

#[test]
fn authenticated_commands_are_exactly_the_host_acl_and_visibility() {
    let host = include_str!("../permissions/host.toml");
    assert_eq!(host.matches("commands.allow = [").count(), 1);
    let list = host.split_once("commands.allow = [").unwrap().1.split_once(']').unwrap().0;
    let mut expected = commands(list.split(','));
    assert_eq!(expected.len(), 26);
    assert!(expected.insert("native_visibility"));
    let arms = PIPE.split_once("match r.command.as_str() {").unwrap().1
        .split_once("_ => Err(Error::new(\"COMMAND_DENIED\"").unwrap().0;
    let actual = commands(arms.lines().filter_map(|l| l.split_once("=>").map(|(k, _)| k)));
    assert_eq!(actual, expected);
}

#[test]
fn handshake_only_allows_preferences_before_native_ready_and_binds_window() {
    let body = PIPE.split_once("async fn handshake(").unwrap().1.split_once("async fn requests(").unwrap().0;
    assert_eq!(body.matches("r.command").count(), 2);
    assert!(body.contains("r.command == \"desktop_settings_get\""));
    let check = body.find("r.command != \"native_ready\"").unwrap();
    let bind = body.find("identity::bind_native_owner(pid, stamp, hwnd)").unwrap();
    assert!(check < bind && bind < body.find("w.ready = true").unwrap());
}

#[test]
#[should_panic(expected = "duplicate command")]
fn duplicate_registration_is_rejected() {
    commands(["\"core_restart\"", "\"core_restart\""]);
}
