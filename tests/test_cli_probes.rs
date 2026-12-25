//! Integration tests for probe-family and diagnose CLI subcommands.

#[path = "test_cli_probes/cli_contract.rs"]
mod cli_contract;
#[path = "test_cli_probes/common.rs"]
mod common;
#[path = "test_cli_probes/diagnose_route.rs"]
mod diagnose_route;
#[path = "test_cli_probes/dns_cli.rs"]
mod dns_cli;
#[path = "test_cli_probes/probe_cli.rs"]
mod probe_cli;
