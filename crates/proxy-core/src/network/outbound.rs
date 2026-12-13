use std::{
    future::Future,
    io,
    net::{IpAddr, SocketAddr},
    sync::{
        Once,
        atomic::{AtomicBool, AtomicU32, Ordering},
    },
};

use socket2::{Domain, Protocol, SockRef, Socket, Type};
use tokio::net::{TcpListener, TcpSocket, TcpStream};

use super::source;

tokio::task_local! {
    static MPTCP: bool;
}

static DEFAULT_MPTCP: AtomicBool = AtomicBool::new(false);
static MPTCP_FALLBACK_LOGGED: Once = Once::new();

#[cfg(target_os = "linux")]
const IPPROTO_MPTCP: i32 = 262;

pub fn set_default_mptcp(enabled: bool) {
    DEFAULT_MPTCP.store(enabled, Ordering::Relaxed);
}

pub fn default_mptcp() -> bool {
    DEFAULT_MPTCP.load(Ordering::Relaxed)
}

pub fn with_mptcp<F: Future>(enabled: bool, future: F) -> impl Future<Output = F::Output> {
    MPTCP.scope(enabled, future)
}

fn mptcp_enabled() -> bool {
    MPTCP
        .try_with(|enabled| *enabled)
        .unwrap_or_else(|_| default_mptcp())
}

fn log_mptcp_fallback(reason: &str) {
    MPTCP_FALLBACK_LOGGED.call_once(|| {
        log::warn!("MPTCP unavailable ({reason}); falling back to standard TCP");
    });
}

fn new_tcp_socket(domain: Domain, mptcp: bool) -> io::Result<Socket> {
    if mptcp {
        #[cfg(target_os = "linux")]
        match Socket::new(domain, Type::STREAM, Some(Protocol::from(IPPROTO_MPTCP))) {
            Ok(socket) => return Ok(socket),
            Err(error)
                if matches!(
                    error.raw_os_error(),
                    Some(
                        libc::EPROTONOSUPPORT
                            | libc::ENOPROTOOPT
                            | libc::EAFNOSUPPORT
                            | libc::EPERM
                            | libc::EINVAL
                    )
                ) =>
            {
                log_mptcp_fallback(&error.to_string());
            }
            Err(error) => return Err(error),
        }
        #[cfg(not(target_os = "linux"))]
        log_mptcp_fallback("requires Linux kernel 5.6+ with MPTCP enabled");
    }
    Socket::new(domain, Type::STREAM, Some(Protocol::TCP))
}

pub fn listen_tcp(address: SocketAddr, mptcp: bool) -> io::Result<TcpListener> {
    let use_mptcp = mptcp || default_mptcp();
    let socket = new_tcp_socket(Domain::for_address(address), use_mptcp)?;
    #[cfg(unix)]
    socket.set_reuse_address(true)?;
    socket.bind(&address.into())?;
    socket.listen(1024)?;
    socket.set_nonblocking(true)?;
    TcpListener::from_std(socket.into())
}

pub fn received_on<F: std::future::Future>(
    ip: Option<IpAddr>,
    future: F,
) -> impl std::future::Future<Output = F::Output> {
    source::receive_on(ip, future)
}

pub fn inherit_receiver<F: std::future::Future>(
    future: F,
) -> impl std::future::Future<Output = F::Output> {
    received_on(source::origin(), future)
}

static IPV4: AtomicU32 = AtomicU32::new(0);
static IPV6: AtomicU32 = AtomicU32::new(0);

#[cfg(target_os = "linux")]
pub const LINUX_BYPASS_MARK: u32 = 0x4000_0000;

pub struct Bypass;

impl Bypass {
    pub fn set(ipv4: u32, ipv6: u32) -> Self {
        IPV4.store(ipv4, Ordering::Relaxed);
        IPV6.store(ipv6, Ordering::Relaxed);
        Self
    }

    pub fn update(&self, ipv4: u32, ipv6: u32) {
        IPV4.store(ipv4, Ordering::Relaxed);
        IPV6.store(ipv6, Ordering::Relaxed);
    }
}

impl Drop for Bypass {
    fn drop(&mut self) {
        IPV4.store(0, Ordering::Relaxed);
        IPV6.store(0, Ordering::Relaxed);
    }
}

fn route_option(target: IpAddr) -> u32 {
    #[cfg(windows)]
    if target.is_loopback() {
        return 0;
    }
    if target.is_ipv4() { &IPV4 } else { &IPV6 }.load(Ordering::Relaxed)
}

fn bypass(socket: &SockRef<'_>, target: IpAddr) -> io::Result<()> {
    let option = route_option(target);
    if option == 0 {
        return Ok(());
    }

    #[cfg(target_os = "linux")]
    socket.set_mark(option)?;

    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;
        use windows_sys::Win32::Networking::WinSock::{
            IP_UNICAST_IF, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, WSAGetLastError, setsockopt,
        };
        if option == u32::MAX {
            return Err(io::ErrorKind::NetworkUnreachable.into());
        }
        let (level, name, value) = if target.is_ipv4() {
            (IPPROTO_IP, IP_UNICAST_IF, option.to_be())
        } else {
            (IPPROTO_IPV6, IPV6_UNICAST_IF, option)
        };
        // IPv4 expects network byte order. IPv6 expects host byte order.
        if unsafe {
            setsockopt(
                socket.as_raw_socket() as usize,
                level,
                name,
                (&raw const value).cast(),
                size_of::<u32>() as i32,
            )
        } != 0
        {
            return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
        }
    }

    #[cfg(not(any(windows, target_os = "linux")))]
    let _ = socket;

    Ok(())
}

#[cfg(target_os = "linux")]
pub fn mark_socket(socket: &SockRef<'_>, target: IpAddr) -> io::Result<()> {
    bypass(socket, target)
}

pub async fn tcp(target: SocketAddr) -> io::Result<TcpStream> {
    let source = source::current().binding(target.ip())?;
    let mptcp = mptcp_enabled();
    if !mptcp && source.is_none() && route_option(target.ip()) == 0 {
        return TcpStream::connect(target).await;
    }
    let socket = create_async_tcp_socket(target, mptcp)?;
    bypass(&SockRef::from(&socket), target.ip())?;
    if let Some(source) = source {
        #[cfg(target_os = "linux")]
        defer_source_port(&socket)?;
        socket.bind(SocketAddr::new(source, 0))?;
    }
    socket.connect(target).await
}

fn create_async_tcp_socket(target: SocketAddr, mptcp: bool) -> io::Result<TcpSocket> {
    #[cfg(target_os = "linux")]
    if mptcp {
        use std::os::fd::{FromRawFd, IntoRawFd};

        let socket = new_tcp_socket(Domain::for_address(target), true)?;
        socket.set_nonblocking(true)?;
        // SAFETY: socket is a newly created, owned non-blocking SOCK_STREAM fd.
        return Ok(unsafe { TcpSocket::from_raw_fd(socket.into_raw_fd()) });
    }
    #[cfg(not(target_os = "linux"))]
    if mptcp {
        log_mptcp_fallback("requires Linux kernel 5.6+ with MPTCP enabled");
    }
    if target.is_ipv4() {
        TcpSocket::new_v4()
    } else {
        TcpSocket::new_v6()
    }
}

#[cfg(target_os = "linux")]
fn defer_source_port(socket: &TcpSocket) -> io::Result<()> {
    use std::os::fd::AsRawFd;

    let enabled: libc::c_int = 1;
    // Allocate the ephemeral port at connect, allowing reuse across different destinations.
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_IP,
            libc::IP_BIND_ADDRESS_NO_PORT,
            (&raw const enabled).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if result == 0 {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(libc::ENOPROTOOPT) {
        return Ok(());
    }
    Err(error)
}

pub async fn tcp_any(addresses: &[SocketAddr]) -> io::Result<TcpStream> {
    let mut last = io::Error::new(io::ErrorKind::AddrNotAvailable, "no outbound addresses");
    let source = source::current();
    for &address in addresses
        .iter()
        .filter(|address| source.allows(address.ip()))
    {
        match tcp(address).await {
            Ok(stream) => return Ok(stream),
            Err(error) => last = error,
        }
    }
    Err(last)
}

pub async fn tcp_authority(address: &str) -> io::Result<TcpStream> {
    if let Ok(socket) = address.parse::<SocketAddr>() {
        return tcp(socket).await;
    }
    let (host, port) = address
        .rsplit_once(':')
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "target requires a port"))?;
    let port = port
        .parse()
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    tcp_host(host, port).await
}

pub async fn tcp_host(host: &str, port: u16) -> io::Result<TcpStream> {
    if let Ok(address) = host.parse::<IpAddr>() {
        return tcp(SocketAddr::new(address, port)).await;
    }
    let addresses = source::Source::default()
        .scope(crate::dns::system::lookup(host, port))
        .await
        .map_err(io::Error::other)?;
    tcp_any(&addresses).await
}

pub(crate) fn udp_local(mut bind: SocketAddr, target: IpAddr) -> io::Result<SocketAddr> {
    if let Some(ip) = source::current().binding(target)? {
        bind.set_ip(ip);
    }
    Ok(bind)
}

pub fn udp(bind: SocketAddr, target: IpAddr) -> io::Result<std::net::UdpSocket> {
    let bind = udp_local(bind, target)?;
    if route_option(target) == 0 {
        return std::net::UdpSocket::bind(bind);
    }
    let socket = Socket::new(Domain::for_address(bind), Type::DGRAM, Some(Protocol::UDP))?;
    bypass(&SockRef::from(&socket), target)?;
    socket.bind(&bind.into())?;
    Ok(socket.into())
}

pub fn udp_async(bind: SocketAddr, target: IpAddr) -> io::Result<tokio::net::UdpSocket> {
    let socket = udp(bind, target)?;
    socket.set_nonblocking(true)?;
    tokio::net::UdpSocket::from_std(socket)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn mptcp_listen_and_dial_loopback_with_fallback() {
        let listener = listen_tcp("127.0.0.1:0".parse().unwrap(), true).unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 5];
            stream.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"mptcp");
            stream.write_all(b"ok").await.unwrap();
        });

        let mut client = with_mptcp(true, tcp(addr)).await.unwrap();
        client.write_all(b"mptcp").await.unwrap();
        let mut reply = [0u8; 2];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"ok");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn task_local_mptcp_overrides_default() {
        let prev = default_mptcp();
        set_default_mptcp(false);
        assert!(!mptcp_enabled());
        with_mptcp(true, async {
            assert!(mptcp_enabled());
        })
        .await;
        set_default_mptcp(true);
        assert!(mptcp_enabled());
        with_mptcp(false, async {
            assert!(!mptcp_enabled());
        })
        .await;
        set_default_mptcp(prev);
    }
}
