use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

/// Error returned by [`UpstreamClient::forward`] when communicating with the local Unbound resolver.
#[derive(Debug)]
pub enum UpstreamError {
    EmptyQuery,
    QueryTooLarge,
    Timeout,
    Io(io::Error),
    InvalidResponse(&'static str),
}

impl fmt::Display for UpstreamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyQuery => write!(f, "query wire shorter than 12-byte DNS header"),
            Self::QueryTooLarge => write!(f, "query wire exceeds 65535-byte DNS TCP limit"),
            Self::Timeout => write!(f, "upstream DNS query timed out"),
            Self::Io(err) => write!(f, "upstream DNS I/O error: {err}"),
            Self::InvalidResponse(msg) => write!(f, "invalid upstream DNS response: {msg}"),
        }
    }
}

impl std::error::Error for UpstreamError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for UpstreamError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

/// Size of one UDP receive buffer: the largest possible DNS datagram.
const UDP_RECV_BUF_LEN: usize = 65535;

/// Idle receive buffers kept for reuse. Bounds retained memory (about 4 MiB) regardless of load
/// spikes; buffers beyond this are simply dropped.
const MAX_POOLED_BUFFERS: usize = 64;

/// UDP + transparent `TC=1` TCP fallback client for local Unbound (`127.0.0.1:5353`).
#[derive(Debug, Clone)]
pub struct UpstreamClient {
    addr: SocketAddr,
    timeout: Duration,
    /// Reusable 64 KiB receive buffers, shared by every clone of the client. Taking a buffer from
    /// here avoids allocating and zeroing 64 KiB for every cache miss.
    buffers: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl UpstreamClient {
    /// Creates an [`UpstreamClient`] targeting `addr` with per-phase timeout `timeout`.
    pub fn new(addr: SocketAddr, timeout: Duration) -> Self {
        Self {
            addr,
            timeout,
            buffers: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// Number of idle receive buffers currently pooled (for tests and diagnostics).
    pub fn pooled_buffers(&self) -> usize {
        self.buffers.lock().map(|b| b.len()).unwrap_or(0)
    }

    fn take_buffer(&self) -> Vec<u8> {
        self.buffers
            .lock()
            .ok()
            .and_then(|mut b| b.pop())
            .unwrap_or_else(|| vec![0u8; UDP_RECV_BUF_LEN])
    }

    fn put_buffer(&self, buf: Vec<u8>) {
        if buf.len() != UDP_RECV_BUF_LEN {
            return;
        }
        if let Ok(mut pool) = self.buffers.lock()
            && pool.len() < MAX_POOLED_BUFFERS
        {
            pool.push(buf);
        }
    }

    /// Returns the configured upstream socket address.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Forwards a raw DNS wire query to the upstream resolver over UDP, retrying
    /// transparently over TCP (RFC 1035 2-byte length prefix) if `TC=1` is set.
    pub async fn forward(&self, query_wire: &[u8]) -> Result<Vec<u8>, UpstreamError> {
        if query_wire.len() < 12 {
            return Err(UpstreamError::EmptyQuery);
        }
        if query_wire.len() > usize::from(u16::MAX) {
            return Err(UpstreamError::QueryTooLarge);
        }
        let req_id = [query_wire[0], query_wire[1]];

        let bind_addr: SocketAddr = if self.addr.is_ipv4() {
            SocketAddr::from(([0, 0, 0, 0], 0))
        } else {
            SocketAddr::from(([0u16; 8], 0))
        };

        let sock = UdpSocket::bind(bind_addr).await?;
        sock.connect(self.addr).await?;
        sock.send(query_wire).await?;

        // The buffer is owned here, outside the timed future, so it goes back to the pool on the
        // success, error and timeout paths alike.
        let mut buf = self.take_buffer();
        let received = tokio::time::timeout(self.timeout, async {
            loop {
                let n = sock.recv(&mut buf).await?;
                if n >= 12 && buf[0] == req_id[0] && buf[1] == req_id[1] && (buf[2] & 0x80) != 0 {
                    return Ok::<usize, UpstreamError>(n);
                }
            }
        })
        .await;
        let udp_resp = match received {
            Ok(Ok(n)) => Ok(buf[..n].to_vec()),
            Ok(Err(err)) => Err(err),
            Err(_) => Err(UpstreamError::Timeout),
        };
        self.put_buffer(buf);
        let udp_resp = udp_resp?;

        // DNS header byte 2 bit 0x02 is the Truncation (TC) flag.
        if udp_resp[2] & 0x02 != 0 {
            return self.forward_tcp(query_wire, req_id).await;
        }

        Ok(udp_resp)
    }

    async fn forward_tcp(
        &self,
        query_wire: &[u8],
        req_id: [u8; 2],
    ) -> Result<Vec<u8>, UpstreamError> {
        tokio::time::timeout(self.timeout, async {
            let mut stream = TcpStream::connect(self.addr).await?;
            let qlen = u16::try_from(query_wire.len())
                .map_err(|_| UpstreamError::QueryTooLarge)?
                .to_be_bytes();
            stream.write_all(&qlen).await?;
            stream.write_all(query_wire).await?;
            stream.flush().await?;

            let mut resp_len_buf = [0u8; 2];
            stream.read_exact(&mut resp_len_buf).await?;
            let resp_len = usize::from(u16::from_be_bytes(resp_len_buf));
            if resp_len < 12 {
                return Err(UpstreamError::InvalidResponse(
                    "TCP DNS response shorter than 12 bytes",
                ));
            }
            let mut resp = vec![0u8; resp_len];
            stream.read_exact(&mut resp).await?;
            if resp[0] != req_id[0] || resp[1] != req_id[1] {
                return Err(UpstreamError::InvalidResponse(
                    "TCP DNS response ID mismatch",
                ));
            }
            if (resp[2] & 0x80) == 0 {
                return Err(UpstreamError::InvalidResponse(
                    "TCP DNS response missing QR=1 bit",
                ));
            }
            Ok(resp)
        })
        .await
        .map_err(|_| UpstreamError::Timeout)?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
    use hickory_proto::rr::rdata::A;
    use hickory_proto::rr::{Name, RData, Record, RecordType};
    use std::net::Ipv4Addr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, UdpSocket};

    #[tokio::test]
    async fn retries_over_tcp_when_udp_response_sets_tc_flag() {
        let udp_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = udp_sock.local_addr().unwrap();
        let tcp_listener = TcpListener::bind(addr).await.unwrap();

        let udp_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let (n, peer) = udp_sock.recv_from(&mut buf).await.unwrap();
            let req = Message::from_vec(&buf[..n]).unwrap();
            let mut resp = Message::response(req.metadata.id, OpCode::Query);
            resp.metadata.truncation = true;
            resp.metadata.recursion_desired = req.metadata.recursion_desired;
            resp.metadata.recursion_available = true;
            resp.metadata.response_code = ResponseCode::NoError;
            for q in req.queries {
                resp.add_query(q);
            }
            let wire = resp.to_vec().unwrap();
            udp_sock.send_to(&wire, peer).await.unwrap();
        });

        let tcp_task = tokio::spawn(async move {
            let (mut stream, _) = tcp_listener.accept().await.unwrap();
            let mut len_buf = [0u8; 2];
            stream.read_exact(&mut len_buf).await.unwrap();
            let qlen = u16::from_be_bytes(len_buf) as usize;
            let mut qbuf = vec![0u8; qlen];
            stream.read_exact(&mut qbuf).await.unwrap();

            let req = Message::from_vec(&qbuf).unwrap();
            let mut resp = Message::response(req.metadata.id, OpCode::Query);
            resp.metadata.truncation = false;
            resp.metadata.recursion_desired = req.metadata.recursion_desired;
            resp.metadata.recursion_available = true;
            resp.metadata.response_code = ResponseCode::NoError;
            for q in &req.queries {
                resp.add_query(q.clone());
            }
            resp.add_answer(Record::from_rdata(
                req.queries[0].name().clone(),
                120,
                RData::A(A(Ipv4Addr::new(93, 184, 216, 34))),
            ));
            let wire = resp.to_vec().unwrap();
            let rlen = (wire.len() as u16).to_be_bytes();
            stream.write_all(&rlen).await.unwrap();
            stream.write_all(&wire).await.unwrap();
            stream.flush().await.unwrap();
        });

        let mut query = Message::query();
        query.metadata.id = 0x4242;
        query.metadata.recursion_desired = true;
        query.add_query(Query::query(
            Name::from_ascii("example.com.").unwrap(),
            RecordType::A,
        ));
        let query_wire = query.to_vec().unwrap();

        let client = UpstreamClient::new(addr, Duration::from_secs(2));
        let resp_wire = client.forward(&query_wire).await.unwrap();
        let resp = Message::from_vec(&resp_wire).unwrap();

        assert_eq!(resp.metadata.id, 0x4242);
        assert_eq!(resp.metadata.message_type, MessageType::Response);
        assert!(!resp.metadata.truncation);
        assert_eq!(resp.answers.len(), 1);
        assert_eq!(
            resp.answers[0].data,
            RData::A(A(Ipv4Addr::new(93, 184, 216, 34)))
        );

        udp_task.await.unwrap();
        tcp_task.await.unwrap();
    }

    fn sample_query(id: u16) -> Vec<u8> {
        let mut query = Message::query();
        query.metadata.id = id;
        query.metadata.recursion_desired = true;
        query.add_query(Query::query(
            Name::from_ascii("example.com.").unwrap(),
            RecordType::A,
        ));
        query.to_vec().unwrap()
    }

    #[tokio::test]
    async fn sequential_queries_reuse_one_receive_buffer() {
        let udp_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = udp_sock.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let udp_sock = std::sync::Arc::new(udp_sock);
            for _ in 0..3 {
                let mut buf = [0u8; 2048];
                let (n, peer) = udp_sock.recv_from(&mut buf).await.unwrap();
                let req = Message::from_vec(&buf[..n]).unwrap();
                let mut resp = Message::response(req.metadata.id, OpCode::Query);
                resp.add_query(req.queries[0].clone());
                udp_sock
                    .send_to(&resp.to_vec().unwrap(), peer)
                    .await
                    .unwrap();
            }
        });

        let client = UpstreamClient::new(addr, Duration::from_secs(2));
        assert_eq!(client.pooled_buffers(), 0);
        for id in 1..=3u16 {
            let resp = client.forward(&sample_query(id)).await.unwrap();
            assert_eq!(u16::from_be_bytes([resp[0], resp[1]]), id);
            // A 64 KiB buffer must not be allocated and zeroed for every cache miss.
            assert_eq!(client.pooled_buffers(), 1, "after query {id}");
        }
        server.await.unwrap();
    }

    #[tokio::test]
    async fn timed_out_query_still_returns_its_buffer_and_pool_is_bounded() {
        let udp_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = udp_sock.local_addr().unwrap();
        let _silent = udp_sock; // never answers

        let client = UpstreamClient::new(addr, Duration::from_millis(50));
        let err = client.forward(&sample_query(7)).await.unwrap_err();
        assert!(matches!(err, UpstreamError::Timeout));
        assert_eq!(client.pooled_buffers(), 1);

        // Many concurrent misses must not leave an unbounded number of idle buffers behind.
        let mut tasks = Vec::new();
        for id in 0..(MAX_POOLED_BUFFERS as u16 + 40) {
            let c = client.clone();
            tasks.push(tokio::spawn(async move {
                let _ = c.forward(&sample_query(id)).await;
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }
        assert!(client.pooled_buffers() <= MAX_POOLED_BUFFERS);
    }

    #[tokio::test]
    async fn ignores_mismatched_udp_id_and_times_out_when_silent() {
        let udp_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = udp_sock.local_addr().unwrap();

        let udp_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let (n, peer) = udp_sock.recv_from(&mut buf).await.unwrap();
            let req = Message::from_vec(&buf[..n]).unwrap();

            // Send bogus packet with mismatched query ID first
            let mut bogus = Message::response(req.metadata.id ^ 0xFFFF, OpCode::Query);
            bogus.add_query(req.queries[0].clone());
            udp_sock
                .send_to(&bogus.to_vec().unwrap(), peer)
                .await
                .unwrap();

            // Then send real matching packet
            let mut real = Message::response(req.metadata.id, OpCode::Query);
            real.add_query(req.queries[0].clone());
            real.add_answer(Record::from_rdata(
                req.queries[0].name().clone(),
                60,
                RData::A(A(Ipv4Addr::new(1, 2, 3, 4))),
            ));
            udp_sock
                .send_to(&real.to_vec().unwrap(), peer)
                .await
                .unwrap();
        });

        let mut query = Message::query();
        query.metadata.id = 0x1337;
        query.add_query(Query::query(
            Name::from_ascii("ok.example.").unwrap(),
            RecordType::A,
        ));
        let query_wire = query.to_vec().unwrap();

        let client = UpstreamClient::new(addr, Duration::from_secs(2));
        let resp_wire = client.forward(&query_wire).await.unwrap();
        let resp = Message::from_vec(&resp_wire).unwrap();
        assert_eq!(resp.metadata.id, 0x1337);
        assert_eq!(resp.answers[0].data, RData::A(A(Ipv4Addr::new(1, 2, 3, 4))));
        udp_task.await.unwrap();

        // Silent UDP socket triggers Timeout
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let silent_client =
            UpstreamClient::new(silent.local_addr().unwrap(), Duration::from_millis(50));
        let err = silent_client.forward(&query_wire).await.unwrap_err();
        assert!(matches!(err, UpstreamError::Timeout));
    }

    #[tokio::test]
    async fn ignores_qr0_udp_packet_and_rejects_qr0_tcp_response() {
        let udp_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = udp_sock.local_addr().unwrap();
        let tcp_listener = TcpListener::bind(addr).await.unwrap();

        let udp_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let (n, peer) = udp_sock.recv_from(&mut buf).await.unwrap();
            // First echo back the QR=0 query itself (matching ID, QR=0) -> must be ignored.
            udp_sock.send_to(&buf[..n], peer).await.unwrap();

            // Then send a real TC=1 QR=1 response to trigger TCP fallback.
            let req = Message::from_vec(&buf[..n]).unwrap();
            let mut tc_resp = Message::response(req.metadata.id, OpCode::Query);
            tc_resp.metadata.truncation = true;
            tc_resp.add_query(req.queries[0].clone());
            udp_sock
                .send_to(&tc_resp.to_vec().unwrap(), peer)
                .await
                .unwrap();
        });

        let tcp_task = tokio::spawn(async move {
            let (mut stream, _) = tcp_listener.accept().await.unwrap();
            let mut len_buf = [0u8; 2];
            stream.read_exact(&mut len_buf).await.unwrap();
            let qlen = u16::from_be_bytes(len_buf) as usize;
            let mut qbuf = vec![0u8; qlen];
            stream.read_exact(&mut qbuf).await.unwrap();

            // Echo QR=0 query bytes back over TCP -> must fail with InvalidResponse.
            stream.write_all(&len_buf).await.unwrap();
            stream.write_all(&qbuf).await.unwrap();
            stream.flush().await.unwrap();
        });

        let mut query = Message::query();
        query.metadata.id = 0x5151;
        query.add_query(Query::query(
            Name::from_ascii("qr0-check.example.").unwrap(),
            RecordType::A,
        ));
        let query_wire = query.to_vec().unwrap();

        let client = UpstreamClient::new(addr, Duration::from_secs(2));
        let err = client.forward(&query_wire).await.unwrap_err();
        assert!(matches!(err, UpstreamError::InvalidResponse(_)));

        udp_task.await.unwrap();
        tcp_task.await.unwrap();
    }
}
