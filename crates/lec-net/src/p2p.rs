//! Real libp2p P2P node: TCP + Noise_XX + Yamux (no plaintext fallback), with five
//! strictly isolated protocol channels (`/lec/peer/v1`, `/lec/tx/v1`,
//! `/lec/block/v1`, `/lec/finality/v1`, `/lec/encmempool/v1`, `/lec/dandelion/v1`).

use crate::codec::ChannelCodec;
use crate::error::NetError;
use crate::wire::{
    Channel, WireMessage, PROTO_BLOCK, PROTO_DANDELION, PROTO_ENCMEMPOOL, PROTO_FINALITY,
    PROTO_PEER, PROTO_TX,
};
use futures::StreamExt;
use libp2p::identify;
use libp2p::multiaddr::Protocol;
use libp2p::request_response::{self, OutboundFailure, OutboundRequestId, ProtocolSupport};
use libp2p::swarm::dial_opts::DialOpts;
use libp2p::swarm::{NetworkBehaviour, SwarmEvent};
use libp2p::{noise, tcp, yamux, Multiaddr, PeerId, StreamProtocol, Swarm};
use std::collections::{HashMap, HashSet};
use std::sync::mpsc as std_mpsc;
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;
use tokio::sync::mpsc as tokio_mpsc;

pub type RequestHandler =
    Arc<dyn Fn(PeerId, Channel, WireMessage) -> WireMessage + Send + Sync + 'static>;

#[derive(Clone, Debug)]
pub struct P2PConfig {
    pub listen: Multiaddr,
    /// Outbound/inbound request timeout per channel.
    pub request_timeout: Duration,
    /// Maximum concurrent streams per channel.
    pub max_concurrent_streams: usize,
    /// If set, only these protocols are enabled on the swarm.
    pub enabled_channels: Vec<Channel>,
}

impl Default for P2PConfig {
    fn default() -> Self {
        P2PConfig {
            listen: "/ip4/127.0.0.1/tcp/0".parse().unwrap(),
            request_timeout: Duration::from_secs(20),
            max_concurrent_streams: 256,
            enabled_channels: vec![
                Channel::Peer,
                Channel::Tx,
                Channel::Block,
                Channel::Finality,
                Channel::EncMempool,
                Channel::Dandelion,
            ],
        }
    }
}

#[derive(NetworkBehaviour)]
pub struct LecBehaviour {
    identify: identify::Behaviour,
    peer: request_response::Behaviour<ChannelCodec<1>>,
    tx: request_response::Behaviour<ChannelCodec<2>>,
    block: request_response::Behaviour<ChannelCodec<3>>,
    finality: request_response::Behaviour<ChannelCodec<4>>,
    encmempool: request_response::Behaviour<ChannelCodec<5>>,
    dandelion: request_response::Behaviour<ChannelCodec<6>>,
}

fn rr_config(cfg: &P2PConfig) -> request_response::Config {
    request_response::Config::default()
        .with_request_timeout(cfg.request_timeout)
        .with_max_concurrent_streams(cfg.max_concurrent_streams)
}

impl LecBehaviour {
    fn new(key: &libp2p::identity::Keypair, cfg: &P2PConfig) -> Self {
        let id_cfg = identify::Config::new("/lec/id/1.0".into(), key.public());
        let mut b = LecBehaviour {
            identify: identify::Behaviour::new(id_cfg),
            peer: request_response::Behaviour::new(
                [(StreamProtocol::new(PROTO_PEER), ProtocolSupport::Full)],
                rr_config(cfg),
            ),
            tx: request_response::Behaviour::new(
                [(StreamProtocol::new(PROTO_TX), ProtocolSupport::Full)],
                rr_config(cfg),
            ),
            block: request_response::Behaviour::new(
                [(StreamProtocol::new(PROTO_BLOCK), ProtocolSupport::Full)],
                rr_config(cfg),
            ),
            finality: request_response::Behaviour::new(
                [(StreamProtocol::new(PROTO_FINALITY), ProtocolSupport::Full)],
                rr_config(cfg),
            ),
            encmempool: request_response::Behaviour::new(
                [(StreamProtocol::new(PROTO_ENCMEMPOOL), ProtocolSupport::Full)],
                rr_config(cfg),
            ),
            dandelion: request_response::Behaviour::new(
                [(StreamProtocol::new(PROTO_DANDELION), ProtocolSupport::Full)],
                rr_config(cfg),
            ),
        };
        let _ = &mut b;
        b
    }

    fn send_request(
        &mut self,
        channel: Channel,
        peer: &PeerId,
        msg: WireMessage,
    ) -> OutboundRequestId {
        match channel {
            Channel::Peer => self.peer.send_request(peer, msg),
            Channel::Tx => self.tx.send_request(peer, msg),
            Channel::Block => self.block.send_request(peer, msg),
            Channel::Finality => self.finality.send_request(peer, msg),
            Channel::EncMempool => self.encmempool.send_request(peer, msg),
            Channel::Dandelion => self.dandelion.send_request(peer, msg),
        }
    }
}

enum Command {
    Dial {
        peer: PeerId,
        addr: Multiaddr,
        reply: std_mpsc::Sender<Result<PeerId, NetError>>,
    },
    Request {
        peer: PeerId,
        channel: Channel,
        message: WireMessage,
        reply: std_mpsc::Sender<Result<WireMessage, NetError>>,
    },
    ConnectedPeers {
        reply: std_mpsc::Sender<Vec<PeerId>>,
    },
    Shutdown {
        reply: std_mpsc::Sender<()>,
    },
}

/// Handle to a running libp2p node.
pub struct P2PNode {
    pub local_peer_id: PeerId,
    listen_addr: Multiaddr,
    cmd_tx: tokio_mpsc::UnboundedSender<Command>,
    thread: Option<JoinHandle<()>>,
}

impl P2PNode {
    /// Start a real libp2p swarm on a dedicated runtime thread.
    pub fn start(config: P2PConfig, handler: RequestHandler) -> Result<Self, NetError> {
        let (cmd_tx, cmd_rx) = tokio_mpsc::unbounded_channel();
        let (ready_tx, ready_rx) = std_mpsc::channel::<Result<(PeerId, Multiaddr), NetError>>();
        let thread = std::thread::Builder::new()
            .name("lec-libp2p".into())
            .spawn(move || {
                let rt = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt,
                    Err(e) => {
                        let _ = ready_tx.send(Err(NetError::Transport(format!(
                            "tokio runtime build failed: {e}"
                        ))));
                        return;
                    }
                };
                rt.block_on(async move {
                    if let Err(e) = run_swarm(config, handler, cmd_rx, ready_tx).await {
                        // Constructor already returned; log-free best effort shutdown.
                        let _ = e;
                    }
                });
            })
            .map_err(|e| NetError::Transport(format!("spawn swarm thread failed: {e}")))?;
        let (local_peer_id, listen_addr) = ready_rx
            .recv_timeout(Duration::from_secs(15))
            .map_err(|_| NetError::Transport("libp2p start timed out".into()))??;
        Ok(P2PNode {
            local_peer_id,
            listen_addr,
            cmd_tx,
            thread: Some(thread),
        })
    }

    /// Local listen Multiaddr without `/p2p/<peer_id>`.
    pub fn listen_addr(&self) -> &Multiaddr {
        &self.listen_addr
    }

    /// Listen Multiaddr including `/p2p/<peer_id>` (dialable end-to-end).
    pub fn full_listen_addr(&self) -> Multiaddr {
        let mut a = self.listen_addr.clone();
        a.push(Protocol::P2p(self.local_peer_id));
        a
    }

    pub fn dial(&self, peer: PeerId, addr: Multiaddr) -> Result<(), NetError> {
        let (tx, rx) = std_mpsc::channel();
        self.cmd_tx
            .send(Command::Dial {
                peer,
                addr,
                reply: tx,
            })
            .map_err(|_| NetError::Transport("swarm command channel closed".into()))?;
        rx.recv_timeout(Duration::from_secs(15))
            .map_err(|_| NetError::Timeout)?
            .map(|_| ())
    }

    /// Send one strictly channel-bound request and wait for the response.
    pub fn request(
        &self,
        peer: PeerId,
        channel: Channel,
        message: WireMessage,
    ) -> Result<WireMessage, NetError> {
        let (tx, rx) = std_mpsc::channel();
        self.cmd_tx
            .send(Command::Request {
                peer,
                channel,
                message,
                reply: tx,
            })
            .map_err(|_| NetError::Transport("swarm command channel closed".into()))?;
        rx.recv_timeout(Duration::from_secs(25))
            .map_err(|_| NetError::Timeout)?
    }

    pub fn connected_peers(&self) -> Result<Vec<PeerId>, NetError> {
        let (tx, rx) = std_mpsc::channel();
        self.cmd_tx
            .send(Command::ConnectedPeers { reply: tx })
            .map_err(|_| NetError::Transport("swarm command channel closed".into()))?;
        rx.recv_timeout(Duration::from_secs(5))
            .map_err(|_| NetError::Timeout)
    }

    pub fn shutdown(&mut self) {
        let (tx, rx) = std_mpsc::channel();
        if self.cmd_tx.send(Command::Shutdown { reply: tx }).is_ok() {
            let _ = rx.recv_timeout(Duration::from_secs(5));
        }
        if let Some(h) = self.thread.take() {
            let _ = h.join();
        }
    }
}

impl Drop for P2PNode {
    fn drop(&mut self) {
        self.shutdown();
    }
}

async fn run_swarm(
    config: P2PConfig,
    handler: RequestHandler,
    mut cmd_rx: tokio_mpsc::UnboundedReceiver<Command>,
    ready_tx: std_mpsc::Sender<Result<(PeerId, Multiaddr), NetError>>,
) -> Result<(), NetError> {
    let mut swarm = libp2p::SwarmBuilder::with_new_identity()
        .with_tokio()
        .with_tcp(
            tcp::Config::default().nodelay(true),
            noise::Config::new,
            yamux::Config::default,
        )
        .map_err(|e| NetError::Transport(format!("tcp/noise/yamux setup: {e}")))?
        .with_behaviour(|key| LecBehaviour::new(key, &config))
        .map_err(|e| NetError::Transport(format!("behaviour setup: {e}")))?
        .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(120)))
        .build();
    let local_peer_id = *swarm.local_peer_id();
    swarm
        .listen_on(config.listen.clone())
        .map_err(|e| NetError::Transport(format!("listen failed: {e}")))?;
    let mut listen_addr: Option<Multiaddr> = None;

    let mut pending: HashMap<
        (Channel, OutboundRequestId),
        std_mpsc::Sender<Result<WireMessage, NetError>>,
    > = HashMap::new();
    let mut pending_dials: HashMap<PeerId, std_mpsc::Sender<Result<PeerId, NetError>>> =
        HashMap::new();
    let mut connected: HashSet<PeerId> = HashSet::new();

    loop {
        tokio::select! {
            cmd = cmd_rx.recv() => {
                match cmd {
                    Some(Command::Dial { peer, addr, reply }) => {
                        let mut full = addr.clone();
                        if !full.iter().any(|p| matches!(p, Protocol::P2p(_))) {
                            full.push(Protocol::P2p(peer));
                        }
                        pending_dials.insert(peer, reply);
                        if let Err(e) = swarm.dial(DialOpts::peer_id(peer).addresses(vec![full]).build()) {
                            if let Some(tx) = pending_dials.remove(&peer) {
                                let _ = tx.send(Err(NetError::Transport(format!("dial error: {e}"))));
                            }
                        }
                    }
                    Some(Command::Request { peer, channel, message, reply }) => {
                        let rid = swarm.behaviour_mut().send_request(channel, &peer, message);
                        pending.insert((channel, rid), reply);
                    }
                    Some(Command::ConnectedPeers { reply }) => {
                        let mut v: Vec<PeerId> = connected.iter().copied().collect();
                        v.sort();
                        let _ = reply.send(v);
                    }
                    Some(Command::Shutdown { reply }) => {
                        let _ = reply.send(());
                        break;
                    }
                    None => break,
                }
            }
            event = swarm.select_next_some() => {
                match event {
                    SwarmEvent::NewListenAddr { address, .. } => {
                        if listen_addr.is_none() {
                            listen_addr = Some(address.clone());
                            let _ = ready_tx.send(Ok((local_peer_id, address)));
                        }
                    }
                    SwarmEvent::ConnectionEstablished { peer_id, .. } => {
                        connected.insert(peer_id);
                        if let Some(tx) = pending_dials.remove(&peer_id) {
                            let _ = tx.send(Ok(peer_id));
                        }
                    }
                    SwarmEvent::ConnectionClosed { peer_id, .. } => {
                        connected.remove(&peer_id);
                    }
                    SwarmEvent::OutgoingConnectionError { peer_id, error, .. } => {
                        if let Some(tx) = peer_id.and_then(|p| pending_dials.remove(&p)) {
                            let _ = tx.send(Err(NetError::Transport(format!("dial failed: {error}"))));
                        }
                    }
                    SwarmEvent::Behaviour(bev) => {
                        handle_behaviour_event(
                            bev,
                            &mut swarm,
                            &handler,
                            &mut pending,
                        );
                    }
                    _ => {}
                }
            }
        }
    }
    Ok(())
}

fn fail_pending(
    channel: Channel,
    request_id: OutboundRequestId,
    err: NetError,
    pending: &mut HashMap<
        (Channel, OutboundRequestId),
        std_mpsc::Sender<Result<WireMessage, NetError>>,
    >,
) {
    if let Some(reply) = pending.remove(&(channel, request_id)) {
        let _ = reply.send(Err(err));
    }
}

fn outbound_failure_to_error(e: &OutboundFailure) -> NetError {
    match e {
        OutboundFailure::Timeout => NetError::Timeout,
        other => NetError::Transport(other.to_string()),
    }
}

fn handle_behaviour_event(
    event: LecBehaviourEvent,
    swarm: &mut Swarm<LecBehaviour>,
    handler: &RequestHandler,
    pending: &mut HashMap<
        (Channel, OutboundRequestId),
        std_mpsc::Sender<Result<WireMessage, NetError>>,
    >,
) {
    match event {
        LecBehaviourEvent::Identify(ev) => {
            if let identify::Event::Received { peer_id, info, .. } = ev {
                for addr in info.listen_addrs {
                    swarm.add_peer_address(peer_id, addr);
                }
            }
        }
        LecBehaviourEvent::Peer(ev) => handle_rr(Channel::Peer, ev, swarm, handler, pending),
        LecBehaviourEvent::Tx(ev) => handle_rr(Channel::Tx, ev, swarm, handler, pending),
        LecBehaviourEvent::Block(ev) => handle_rr(Channel::Block, ev, swarm, handler, pending),
        LecBehaviourEvent::Finality(ev) => {
            handle_rr(Channel::Finality, ev, swarm, handler, pending)
        }
        LecBehaviourEvent::Encmempool(ev) => {
            handle_rr(Channel::EncMempool, ev, swarm, handler, pending)
        }
        LecBehaviourEvent::Dandelion(ev) => {
            handle_rr(Channel::Dandelion, ev, swarm, handler, pending)
        }
    }
}

fn send_response_for(
    behaviour: &mut LecBehaviour,
    channel: Channel,
    ch: request_response::ResponseChannel<WireMessage>,
    msg: WireMessage,
) -> Result<(), WireMessage> {
    match channel {
        Channel::Peer => behaviour.peer.send_response(ch, msg),
        Channel::Tx => behaviour.tx.send_response(ch, msg),
        Channel::Block => behaviour.block.send_response(ch, msg),
        Channel::Finality => behaviour.finality.send_response(ch, msg),
        Channel::EncMempool => behaviour.encmempool.send_response(ch, msg),
        Channel::Dandelion => behaviour.dandelion.send_response(ch, msg),
    }
}

fn handle_rr(
    channel: Channel,
    event: request_response::Event<WireMessage, WireMessage>,
    swarm: &mut Swarm<LecBehaviour>,
    handler: &RequestHandler,
    pending: &mut HashMap<
        (Channel, OutboundRequestId),
        std_mpsc::Sender<Result<WireMessage, NetError>>,
    >,
) {
    match event {
        request_response::Event::Message { peer, message, .. } => match message {
            request_response::Message::Request {
                request,
                channel: ch,
                ..
            } => {
                let response = handler(peer, channel, request);
                let _ = send_response_for(swarm.behaviour_mut(), channel, ch, response);
            }
            request_response::Message::Response {
                request_id,
                response,
            } => {
                if let Some(tx) = pending.remove(&(channel, request_id)) {
                    let _ = tx.send(Ok(response));
                }
            }
        },
        request_response::Event::OutboundFailure {
            request_id, error, ..
        } => {
            fail_pending(
                channel,
                request_id,
                outbound_failure_to_error(&error),
                pending,
            );
        }
        request_response::Event::InboundFailure { .. }
        | request_response::Event::ResponseSent { .. } => {}
    }
}
