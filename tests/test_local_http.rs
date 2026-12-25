//! Local-fixture integration tests for probes and CLI reporting.

#![cfg(feature = "test-server")]

#[path = "test_local_http/cli_diagnose.rs"]
mod cli_diagnose;
#[path = "test_local_http/cli_reports.rs"]
mod cli_reports;
#[path = "test_local_http/cli_reports2.rs"]
mod cli_reports2;
#[path = "test_local_http/common.rs"]
mod common;
#[path = "test_local_http/dns_cli.rs"]
mod dns_cli;
#[path = "test_local_http/dns_wire.rs"]
mod dns_wire;
#[path = "test_local_http/expect.rs"]
mod expect;
#[path = "test_local_http/http_probes.rs"]
mod http_probes;
#[path = "test_local_http/http_validation.rs"]
mod http_validation;
#[path = "test_local_http/http_wire.rs"]
mod http_wire;
#[path = "test_local_http/probes.rs"]
mod probes;
