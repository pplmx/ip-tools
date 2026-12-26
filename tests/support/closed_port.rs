use std::net::SocketAddr;

#[cfg(unix)]
pub fn closed_loopback_port() -> SocketAddr {
    use std::os::fd::{FromRawFd, OwnedFd};
    use std::sync::{LazyLock, Mutex};

    static RESERVED: LazyLock<Mutex<Vec<OwnedFd>>> = LazyLock::new(|| Mutex::new(Vec::new()));

    // SAFETY: every FFI call receives initialized pointers of the documented
    // size; `fd` is an owned socket descriptor converted to `OwnedFd` exactly
    // once and kept alive so the bound port stays reserved without listening.
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0);
        assert!(fd >= 0, "socket: {}", std::io::Error::last_os_error());
        let mut addr: libc::sockaddr_in = std::mem::zeroed();
        addr.sin_family = libc::AF_INET as libc::sa_family_t;
        addr.sin_port = 0;
        addr.sin_addr = libc::in_addr {
            s_addr: u32::from_ne_bytes([127, 0, 0, 1]),
        };
        #[cfg(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly"
        ))]
        {
            addr.sin_len = std::mem::size_of::<libc::sockaddr_in>() as u8;
        }
        let len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
        if libc::bind(fd, (&raw const addr).cast::<libc::sockaddr>(), len) != 0 {
            let err = std::io::Error::last_os_error();
            libc::close(fd);
            panic!("bind reserved port: {err}");
        }
        let mut bound: libc::sockaddr_in = std::mem::zeroed();
        let mut bound_len = len;
        if libc::getsockname(fd, (&raw mut bound).cast::<libc::sockaddr>(), &raw mut bound_len) != 0 {
            let err = std::io::Error::last_os_error();
            libc::close(fd);
            panic!("getsockname reserved port: {err}");
        }
        let port = u16::from_be(bound.sin_port);
        assert_ne!(port, 0, "kernel returned ephemeral port 0");
        let owned = OwnedFd::from_raw_fd(fd);
        RESERVED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(owned);
        SocketAddr::from(([127, 0, 0, 1], port))
    }
}

#[cfg(not(unix))]
pub fn closed_loopback_port() -> SocketAddr {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind probe port");
    listener.local_addr().expect("probe port addr")
}
