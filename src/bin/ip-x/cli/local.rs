use super::output::{JSON_SCHEMA_VERSION, print_json, print_stdout};
use clap::ArgMatches;
use ip_x::text::escape_control_chars;
use ip_x::{get_local_ip, list_net_ifs};
use serde::Serialize;
use std::net::IpAddr;
use std::process::ExitCode;

pub(super) fn handle_get(sub_m: &ArgMatches) -> ExitCode {
    let json = sub_m.get_flag("json");
    match get_local_ip() {
        Ok(ip) => {
            let out_ok = if json {
                print_json(&IpOutput {
                    schema_version: JSON_SCHEMA_VERSION,
                    ip,
                })
            } else {
                print_stdout(&format!("{ip}\n"))
            };
            if out_ok { ExitCode::SUCCESS } else { ExitCode::FAILURE }
        }
        Err(e) => report_runtime_error(json, &e.to_string()),
    }
}

fn report_runtime_error(json: bool, error: &str) -> ExitCode {
    if json {
        let _ = print_json(&ErrorOutput {
            schema_version: JSON_SCHEMA_VERSION,
            error,
        });
    } else {
        eprintln!("Error: {error}");
    }
    ExitCode::FAILURE
}

pub(super) fn handle_list(sub_m: &ArgMatches) -> ExitCode {
    let json = sub_m.get_flag("json");
    match list_net_ifs() {
        Ok(net_ifs) => {
            let out_ok = if json {
                let interfaces: Vec<InterfaceOutput> = net_ifs
                    .iter()
                    .map(|(name, ip)| InterfaceOutput {
                        name: name.clone(),
                        ip: *ip,
                    })
                    .collect();
                print_json(&InterfacesOutput {
                    schema_version: JSON_SCHEMA_VERSION,
                    interfaces,
                })
            } else {
                use std::fmt::Write as _;
                let mut text = String::new();
                for (name, ip) in &net_ifs {
                    let _ = writeln!(text, "{}: {ip}", escape_control_chars(name));
                }
                print_stdout(&text)
            };
            if out_ok { ExitCode::SUCCESS } else { ExitCode::FAILURE }
        }
        Err(e) => report_runtime_error(json, &e.to_string()),
    }
}

#[derive(Serialize)]
struct IpOutput {
    schema_version: u32,
    ip: IpAddr,
}

#[derive(Serialize)]
struct InterfaceOutput {
    name: String,
    ip: IpAddr,
}

#[derive(Serialize)]
struct InterfacesOutput {
    schema_version: u32,
    interfaces: Vec<InterfaceOutput>,
}

#[derive(Serialize)]
struct ErrorOutput<'a> {
    schema_version: u32,
    error: &'a str,
}
