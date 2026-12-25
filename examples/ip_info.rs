//! Print the local IP address and network interfaces.

use ip_tools::text::escape_control_chars;
use ip_tools::{get_local_ip, list_net_ifs};

fn main() {
    match get_local_ip() {
        Ok(ip) => println!("local IP: {ip}"),
        Err(e) => eprintln!("error: {e}"),
    }

    match list_net_ifs() {
        Ok(interfaces) => {
            println!("network interfaces:");
            for (name, ip) in &interfaces {
                println!("  {}: {ip}", escape_control_chars(name));
            }
        }
        Err(e) => eprintln!("error: {e}"),
    }
}
