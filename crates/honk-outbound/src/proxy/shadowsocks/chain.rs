//! An SS exit sends one sealed datagram to its server through the entry's UDP association.
use super::*;
use crate::proxy::{
    HopIoFailure, PacketRejection, PreparedUdpTransport, RegisteredProtocol, SourceSendReadiness,
};
use crate::runtime::NodeRuntime;
use std::time::Duration;

// Native sends can be polled from scratch until the socket accepts a datagram.
// XUDP must retain its pending writer command across polls.
pub(super) enum Entry {
    Native(Arc<dyn PacketTransport>),
    #[cfg(feature = "rprx")]
    Xudp(Arc<crate::proxy::vless::cool::VlessXudpTransport>),
}

impl Entry {
    fn transport(&self) -> &dyn PacketTransport {
        match self {
            Self::Native(io) => io.as_ref(),
            #[cfg(feature = "rprx")]
            Self::Xudp(io) => io.as_ref(),
        }
    }
}

pub(in crate::proxy) struct SsExit {
    crypto: SsUdpCrypto,
    peer: SocketAddr,
    name: Option<Box<str>>,
    target: SocketAddr,
    domain: Option<Box<str>>,
    socks: Vec<u8>,
    ports: addr::ReplyPorts,
}

impl SsExit {
    pub(in crate::proxy) fn new(
        node: &Node,
        peer: SocketAddr,
        name: Option<&str>,
        target: SocketAddr,
        domain: Option<&str>,
    ) -> anyhow::Result<Self> {
        Ok(Self {
            crypto: SsUdpCrypto::new(node)?,
            peer,
            name: name.map(Into::into),
            target,
            domain: domain.map(Into::into),
            socks: addr::encode_address(target, domain)?,
            ports: Default::default(),
        })
    }

    pub(in crate::proxy) async fn prepare(
        self,
        handler: &RegisteredProtocol,
        entry: &Arc<NodeRuntime>,
        timeout: Duration,
    ) -> anyhow::Result<PreparedUdpTransport<dyn MultiTargetTransport>> {
        let name = self.name.as_deref();
        match handler {
            RegisteredProtocol::Socks5 | RegisteredProtocol::Shadowsocks => {
                let io = handler
                    .dial_udp_transport_runtime(entry.clone(), self.peer, name, timeout)
                    .await?;
                anyhow::ensure!(
                    io.multi_target()
                        .is_some_and(|t| t.atomic_datagrams().is_some()),
                    "SS UDP entry lacks atomic addressed sends"
                );
                Ok(PreparedUdpTransport::ready(self.attach(Entry::Native(io))))
            }
            #[cfg(feature = "rprx")]
            RegisteredProtocol::VLess(handler) => {
                let (stream, preparation) =
                    handler.prepare_retained_mux_carrier(entry, timeout).await?;
                let io =
                    crate::proxy::vless::cool::connect_single_xudp(stream, self.peer, name, [0; 8])
                        .await?;
                Ok(PreparedUdpTransport::new(async move {
                    preparation.commit()?;
                    Ok(self.attach(Entry::Xudp(io)))
                }))
            }
            _ => Err(PacketRejection::Policy.into()),
        }
    }

    pub(super) fn attach(self, carrier: Entry) -> Arc<dyn MultiTargetTransport> {
        Arc::new(Chained {
            exit: self,
            carrier,
            scratch: Default::default(),
        })
    }

    fn seal(&self, send: PacketSend<'_>, limit: usize) -> io::Result<Vec<u8>> {
        let (target, domain) = send.target(self.target, self.domain.as_deref());
        let domain = addr::dialed_name(self.domain.as_deref(), domain);
        let mut address = [0; MAX_SOCKS_ADDR_LEN];
        let len = encode_socks_addr(target, domain, &mut address)?;
        let size = self.crypto.overhead() + len + send.data.len();
        if size > limit {
            return Err(PacketRejection::InvalidSize.into());
        }
        let mut wire = Vec::with_capacity(size);
        let socks = &address[..len];
        match &self.crypto {
            SsUdpCrypto::Legacy(c) => c.seal(&mut wire, socks, send.data)?,
            SsUdpCrypto::V2022(s) => s.tx_batch()(&mut wire, socks, target.port(), send.data)?,
        }
        // DNS padding can push an otherwise valid packet past the entry's limit.
        if wire.len() > limit {
            return Err(PacketRejection::InvalidSize.into());
        }
        Ok(wire)
    }

    fn open(
        &self,
        from: SocketAddr,
        wire: &mut [u8],
    ) -> Option<(std::ops::Range<usize>, SocketAddr)> {
        // For a name resolved by the entry, only the server port is known locally.
        if from.port() != self.peer.port()
            || (self.name.is_none() && from.ip().to_canonical() != self.peer.ip())
        {
            return None;
        }
        self.crypto
            .decoder(self.target, self.domain.as_deref(), &self.ports)(wire)
    }
}

struct Chained {
    exit: SsExit,
    carrier: Entry,
    scratch: tokio::sync::Mutex<Option<Box<[u8]>>>,
}

impl fmt::Debug for Chained {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChainedSsUdp")
            .field("target", &self.exit.target)
            .finish()
    }
}

impl Chained {
    fn entry(&self) -> &dyn MultiTargetTransport {
        self.carrier
            .transport()
            .multi_target()
            .expect("addressed SS carrier")
    }
}

impl PacketTransport for Chained {
    fn multi_target(&self) -> Option<&dyn MultiTargetTransport> {
        Some(self)
    }
    fn relay_addr(&self) -> SocketAddr {
        self.exit.target
    }
    fn allows_full_cone_replies(&self) -> bool {
        true
    }
    fn max_payload_size(&self) -> u16 {
        (self.carrier.transport().max_payload_size() as usize)
            .saturating_sub(self.exit.crypto.overhead() + self.exit.socks.len()) as u16
    }
    fn size_rejection_is_packet_local(&self) -> bool {
        true
    }
    fn send_timeout_is_congestion(&self) -> bool {
        self.carrier.transport().send_timeout_is_congestion()
    }
    fn receive_backlog(&self) -> bool {
        self.carrier.transport().receive_backlog()
    }

    fn start_send<'a>(&'a self, send: PacketSend<'a>) -> SendUdpFuture<'a> {
        if let Some(reason) = send.refusal(true) {
            return SendUdpFuture::Rejected(reason);
        }
        let wire = match self
            .exit
            .seal(send, self.carrier.transport().max_payload_size() as usize)
        {
            Ok(wire) => wire,
            Err(error) => return SendUdpFuture::stateful(std::future::ready(Err(error))),
        };
        match &self.carrier {
            Entry::Native(io) => SendUdpFuture::stateful(std::future::poll_fn(move |cx| {
                std::pin::pin!(io.start_send(PacketSend {
                    destination: Some((self.exit.peer, self.exit.name.as_deref())),
                    data: &wire,
                    ..send
                }))
                .poll(cx)
                .map_err(|e| HopIoFailure::io(0, e, true))
            })),
            #[cfg(feature = "rprx")]
            Entry::Xudp(io) => {
                let current = send.current.unwrap_or(&|| true);
                let admitted = send.admitted;
                SendUdpFuture::stateful(async move {
                    io.send_to_checked(
                        self.exit.peer,
                        self.exit.name.as_deref(),
                        &wire,
                        admitted,
                        current,
                    )
                    .await
                    .map_err(|e| HopIoFailure::io(0, e, true))
                })
            }
        }
    }

    fn receive<'a>(&'a self, mut slots: PacketSlots<'a>) -> RecvUdpFuture<'a> {
        RecvUdpFuture::new(async move {
            let out = slots.first()?;
            let mut guard;
            let (wire, mut short) = if out.len() < UDP_PACKET_BUFFER_SIZE {
                guard = self.scratch.lock().await;
                (
                    guard
                        .get_or_insert_with(|| vec![0; UDP_PACKET_BUFFER_SIZE].into_boxed_slice())
                        .as_mut(),
                    Some(out),
                )
            } else {
                (out, None)
            };
            loop {
                // The full-size native read and XUDP queue poll leave no partial
                // datagram in the receive future on Pending.
                let (n, from) = std::future::poll_fn(|cx| {
                    std::pin::pin!(self.carrier.transport().recv_packet(wire)).poll(cx)
                })
                .await
                .map_err(|e| HopIoFailure::io(0, e, true))?;
                let Some((range, peer)) = self.exit.open(from, &mut wire[..n]) else {
                    continue;
                };
                let n = range.len();
                if let Some(out) = short.as_deref_mut() {
                    let Some(dst) = out.get_mut(..n) else {
                        continue;
                    };
                    dst.copy_from_slice(&wire[range]);
                } else {
                    wire.copy_within(range, 0);
                }
                return Ok(slots.filled((n, peer)));
            }
        })
    }
}

impl MultiTargetTransport for Chained {
    fn enable_dialed_domain_reply_ports(&self) {
        self.exit.ports.enable();
    }
    fn is_interruption(&self, error: &io::Error) -> bool {
        self.entry().is_interruption(error)
    }
    fn reuse_attachment(&self) -> Option<Option<SocketAddr>> {
        self.entry().reuse_attachment()
    }
    fn budget_exhausted(&self) -> bool {
        self.entry().budget_exhausted()
    }
    fn send_usable(&self) -> SourceSendReadiness<'_> {
        self.entry().send_usable()
    }
    fn frame_stream_torn(&self) -> bool {
        self.entry().frame_stream_torn()
    }
}
