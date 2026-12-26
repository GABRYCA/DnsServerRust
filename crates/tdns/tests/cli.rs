//! CLI smoke tests.

use assert_cmd::Command;
use predicates::prelude::*;

fn tdns() -> Command {
    Command::cargo_bin("tdns").expect("binary")
}

#[test]
fn prints_version() {
    tdns()
        .arg("version")
        .assert()
        .success()
        .stdout(predicate::str::contains(concat!(
            "tdns ",
            env!("CARGO_PKG_VERSION")
        )))
        .stdout(predicate::str::contains("GPL-3.0"));
}

#[test]
fn help_lists_commands() {
    tdns()
        .arg("--help")
        .assert()
        .success()
        .stdout(predicate::str::contains("serve"))
        .stdout(predicate::str::contains("check-config"))
        .stdout(predicate::str::contains("healthcheck"));
}

#[test]
fn config_init_then_check_config() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("tdns.toml");

    tdns()
        .args(["config-init", "--config"])
        .arg(&config)
        .assert()
        .success()
        .stdout(predicate::str::contains("wrote sample configuration"));
    assert!(config.exists());

    tdns()
        .args(["check-config", "--config"])
        .arg(&config)
        .assert()
        .success()
        .stdout(predicate::str::contains("configuration is valid"));
}

#[test]
fn config_init_refuses_to_overwrite() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("tdns.toml");
    std::fs::write(&config, "[server]\n").unwrap();

    tdns()
        .args(["config-init", "--config"])
        .arg(&config)
        .assert()
        .failure()
        .stderr(predicate::str::contains("already exists"));

    tdns()
        .args(["config-init", "--force", "--config"])
        .arg(&config)
        .assert()
        .success();
}

#[test]
fn check_config_rejects_unknown_keys() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("tdns.toml");
    std::fs::write(&config, "[server]\nnot_a_setting = true\n").unwrap();

    tdns()
        .args(["check-config", "--config"])
        .arg(&config)
        .assert()
        .failure();
}

#[test]
fn healthcheck_against_mock_http_server() {
    use std::{
        io::{Read, Write},
        net::TcpListener,
    };

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buffer = [0u8; 1024];
        let _ = stream.read(&mut buffer);
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .unwrap();
    });

    tdns()
        .args(["healthcheck", "--url"])
        .arg(format!("http://{address}/health"))
        .assert()
        .success();
    server.join().unwrap();
}

#[test]
fn service_help_lists_lifecycle_commands() {
    tdns()
        .args(["service", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains("install"))
        .stdout(predicate::str::contains("uninstall"))
        .stdout(predicate::str::contains("start"))
        .stdout(predicate::str::contains("stop"))
        .stdout(predicate::str::contains("restart"))
        .stdout(predicate::str::contains("status"));
}

#[cfg(windows)]
#[test]
fn service_install_requires_a_configuration_file() {
    tdns()
        .args(["service", "install", "--name", "tdns-test-zzz"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("--config"));
}

#[cfg(not(windows))]
#[test]
fn service_install_is_windows_only() {
    tdns()
        .args(["service", "install", "--name", "tdns-test-zzz"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("only available on Windows"));
}

#[cfg(windows)]
#[test]
fn service_run_outside_the_scm_fails_with_guidance() {
    tdns()
        .args([
            "--config",
            "tdns.toml",
            "service",
            "run",
            "--name",
            "tdns-test-zzz",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("Service Control Manager"));
}

#[cfg(windows)]
#[test]
fn service_status_reports_a_missing_service() {
    tdns()
        .args(["service", "status", "--name", "tdns-missing-service-zzz"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("tdns-missing-service-zzz"));
}

#[cfg(not(windows))]
#[test]
fn service_management_is_windows_only() {
    tdns()
        .args(["service", "status"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("only available on Windows"));
}
