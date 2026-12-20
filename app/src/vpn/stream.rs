//! NetStack의 TCP 연결을 `vpn_api::VpnStream` 계약으로 노출하는 구현.

use std::io;
use std::net::Shutdown;
use std::time::Duration;

use crate::netstack::NetTcpStream;
use crate::vpn_api::VpnStream;

impl VpnStream for NetTcpStream {
    fn try_clone_box(&self) -> io::Result<Box<dyn VpnStream>> {
        Ok(Box::new(self.try_clone()?))
    }

    fn shutdown(&self, how: Shutdown) -> io::Result<()> {
        NetTcpStream::shutdown(self, how)
    }

    fn set_read_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        NetTcpStream::set_read_timeout(self, dur)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn net_tcp_stream_is_a_vpn_stream() {
        fn assert_vpn_stream<T: VpnStream>() {}
        assert_vpn_stream::<NetTcpStream>();
    }
}
