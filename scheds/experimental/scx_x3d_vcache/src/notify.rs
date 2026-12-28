use std::os::{
    linux::net::SocketAddrExt,
    unix::{
        ffi::OsStrExt,
        net::{SocketAddr, UnixDatagram},
    },
};
use std::{env, ffi::OsStr, io, path::Path};

fn send(path: &OsStr, message: &str) -> io::Result<()> {
    let addr = match path.as_bytes().strip_prefix(b"@") {
        Some(name) => SocketAddr::from_abstract_name(name)?,
        None => SocketAddr::from_pathname(Path::new(path))?,
    };
    let socket = UnixDatagram::unbound()?;
    socket.set_nonblocking(true)?;
    socket.send_to_addr(message.as_bytes(), &addr)?;
    Ok(())
}

pub fn notify(message: &str) {
    if let Some(path) = env::var_os("NOTIFY_SOCKET").filter(|s| !s.is_empty())
        && let Err(error) = send(&path, message)
    {
        eprintln!("sd_notify failed: {error}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn filesystem_socket_receives_ready() {
        let dir = tempfile::tempdir_in(".").unwrap();
        // Keep the socket address short even in deep build directories.
        let path = Path::new(dir.path().file_name().unwrap()).join("notify");
        let socket = UnixDatagram::bind(&path).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        send(path.as_os_str(), "READY=1").unwrap();
        let mut buffer = [0; 32];
        let n = socket.recv(&mut buffer).unwrap();
        assert_eq!(&buffer[..n], b"READY=1");
    }

    #[test]
    fn abstract_socket_receives_exact_datagrams() {
        let name = format!("x3d-test-{}", std::process::id());
        let addr = SocketAddr::from_abstract_name(name.as_bytes()).unwrap();
        let socket = UnixDatagram::bind_addr(&addr).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        for message in [
            "READY=1\nSTATUS=x3d_vcache_rs active",
            "WATCHDOG=1",
            "STOPPING=1",
        ] {
            send(OsStr::new(&format!("@{name}")), message).unwrap();
            let mut buffer = [0; 64];
            let n = socket.recv(&mut buffer).unwrap();
            assert_eq!(&buffer[..n], message.as_bytes());
        }
    }
}
