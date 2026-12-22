//! Tests of the machine's sockets on loopback: a socket's datagrams reach
//! the pump's channel, sends go out, and a send that fails is reported.

use std::time::Duration;

use super::*;
use crate::nostr::machine::rendezvous::{Input, SocketId};

const SOON: Duration = Duration::from_secs(5);

#[tokio::test]
async fn a_socket_pump_forwards_datagrams_and_sends_what_it_is_given() {
    let (datagrams, mut received) = mpsc::channel(DATAGRAM_BACKLOG);
    let (inbox, _rx) = mpsc::unbounded_channel();
    let mut sockets = Sockets::new(datagrams, inbox);
    let socket = SocketId(1);
    let Input::SocketBound {
        socket: bound,
        local,
    } = sockets.bind(socket)
    else {
        panic!("the socket did not bind");
    };
    assert_eq!(bound, socket);
    assert!(local.ip().is_unspecified(), "bound on the wildcard");

    let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    sockets.send(socket, peer.local_addr().unwrap(), b"out".to_vec());
    let mut buf = [0u8; 16];
    let (len, from) = tokio::time::timeout(SOON, peer.recv_from(&mut buf))
        .await
        .expect("the send arrived within the wait")
        .unwrap();
    assert_eq!(&buf[..len], b"out");
    assert_eq!(from.port(), local.port());
    peer.send_to(b"in", ("127.0.0.1", local.port()))
        .await
        .unwrap();

    let (on, src, bytes) = tokio::time::timeout(SOON, received.recv())
        .await
        .expect("a datagram within the wait")
        .expect("the channel is open");
    assert_eq!(on, socket);
    assert_eq!(src.ip(), std::net::IpAddr::from([127, 0, 0, 1]));
    assert_eq!(bytes, b"in");
    sockets.release(socket);
}

#[tokio::test]
async fn a_send_that_fails_is_reported_with_its_error() {
    let (datagrams, _received) = mpsc::channel(DATAGRAM_BACKLOG);
    let (inbox, mut rx) = mpsc::unbounded_channel();
    let mut sockets = Sockets::new(datagrams, inbox);
    let socket = SocketId(1);
    assert!(matches!(sockets.bind(socket), Input::SocketBound { .. }));
    // A broadcast address without SO_BROADCAST: the send fails at once.
    let dst: SocketAddr = "255.255.255.255:9".parse().unwrap();
    sockets.send(socket, dst, b"x".to_vec());
    let reported = tokio::time::timeout(SOON, rx.recv())
        .await
        .expect("a report within the wait")
        .expect("the inbox is open");
    match reported {
        Msg::Input(Input::SendFailed {
            socket: on,
            dst: to,
            error,
        }) => {
            assert_eq!((on, to), (socket, dst));
            assert!(!error.is_empty());
        }
        other => panic!("not a send failure: {other:?}"),
    }
    sockets.close_all();
}

/// A punched socket is handed over after every send queued ahead of the
/// hand-over has gone out: the ack a node sends to the probe it adopts is
/// what lets the peer adopt in turn.
#[tokio::test]
async fn a_send_queued_before_the_hand_over_goes_out_before_the_socket_is_handed_over() {
    let (datagrams, _received) = mpsc::channel(DATAGRAM_BACKLOG);
    let (inbox, _rx) = mpsc::unbounded_channel();
    let mut sockets = Sockets::new(datagrams, inbox);
    let socket = SocketId(1);
    let Input::SocketBound { local, .. } = sockets.bind(socket) else {
        panic!("the socket did not bind");
    };
    let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (handed, handed_over) = tokio::sync::oneshot::channel();

    sockets.send(socket, peer.local_addr().unwrap(), b"ack".to_vec());
    sockets.adopt(socket, move |adopted| {
        let _ = handed.send(adopted);
    });

    let mut buf = [0u8; 16];
    let (len, _) = tokio::time::timeout(SOON, peer.recv_from(&mut buf))
        .await
        .expect("the send queued before the hand-over was lost")
        .unwrap();
    assert_eq!(&buf[..len], b"ack");
    let adopted = tokio::time::timeout(SOON, handed_over)
        .await
        .expect("the socket was not handed over")
        .unwrap();
    assert_eq!(adopted.local_addr().unwrap().port(), local.port());
}

/// How long a test lets a failing socket run.
#[cfg(unix)]
const A_WHILE: Duration = Duration::from_millis(500);

/// A loopback socket whose every receive fails at once and always will, as
/// on one the system has closed under a sleeping app: its receiving side is
/// shut down, so a receive returns with no datagram and no source. It can
/// still send.
#[cfg(unix)]
fn dead_socket() -> UdpSocket {
    use std::os::fd::AsRawFd;

    let socket = bind_on("127.0.0.1:0".parse().unwrap())
        .map_err(|(_, e)| e)
        .expect("bind a loopback socket");
    // Only a connected socket can be shut down, and only an unconnected one
    // can send to an address, so it is connected just for the shutdown.
    socket.connect(socket.local_addr().unwrap()).unwrap();
    socket2::SockRef::from(&socket)
        .shutdown(std::net::Shutdown::Read)
        .expect("shut the receiving side down");
    // SAFETY: an all-zero sockaddr is valid, and its family is AF_UNSPEC.
    let nowhere: libc::sockaddr = unsafe { std::mem::zeroed() };
    // SAFETY: the descriptor is open for the call, and `nowhere` is a live
    // sockaddr of the stated size. The result is not read: macOS disconnects
    // the socket and still answers EAFNOSUPPORT.
    unsafe {
        libc::connect(
            socket.as_raw_fd(),
            &nowhere,
            std::mem::size_of::<libc::sockaddr>() as libc::socklen_t,
        );
    }
    assert!(socket.peer_addr().is_err(), "still connected");
    UdpSocket::from_std(socket).expect("register the socket")
}

/// A socket that keeps failing is not read in a tight loop: with nobody
/// reading the inbox, its reports stay few, and it still sends and is still
/// handed over.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_socket_whose_receives_always_fail_does_not_fill_the_inbox() {
    let (datagrams, _received) = mpsc::channel(DATAGRAM_BACKLOG);
    let (inbox, mut rx) = mpsc::unbounded_channel();
    let (commands, outgoing) = mpsc::unbounded_channel();
    let socket = SocketId(1);
    let task = tokio::spawn(run(socket, dead_socket(), outgoing, datagrams, inbox));

    tokio::time::sleep(A_WHILE).await;

    let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dst = peer.local_addr().unwrap();
    assert!(commands.send(Command::Send(dst, b"ack".to_vec())).is_ok());
    let mut buf = [0u8; 16];
    let (len, _) = tokio::time::timeout(SOON, peer.recv_from(&mut buf))
        .await
        .expect("a socket that cannot receive still sends")
        .unwrap();
    assert_eq!(&buf[..len], b"ack");

    let (handed, handed_over) = tokio::sync::oneshot::channel();
    let hand_over: HandOver = Box::new(move |adopted| {
        let _ = handed.send(adopted);
    });
    assert!(commands.send(Command::Adopt(hand_over)).is_ok());
    tokio::time::timeout(SOON, handed_over)
        .await
        .expect("the socket was not handed over")
        .unwrap();
    task.await.unwrap();

    let mut reports = 0;
    while let Ok(msg) = rx.try_recv() {
        assert!(
            matches!(msg, Msg::Input(Input::RecvError { socket: on, .. }) if on == socket),
            "not a receive error: {msg:?}"
        );
        reports += 1;
    }
    assert!(reports > 0, "the receives did not fail");
    assert!(
        reports <= MAX_REPORTS,
        "{reports} receive errors were left in the inbox after {A_WHILE:?}"
    );
}

/// Sends that all fail leave few reports too, however many are asked for.
#[tokio::test]
async fn sends_that_always_fail_do_not_fill_the_inbox() {
    const SENDS: usize = 5000;

    let (datagrams, _received) = mpsc::channel(DATAGRAM_BACKLOG);
    let (inbox, mut rx) = mpsc::unbounded_channel();
    let mut sockets = Sockets::new(datagrams, inbox);
    let socket = SocketId(1);
    assert!(matches!(sockets.bind(socket), Input::SocketBound { .. }));
    // A broadcast address without SO_BROADCAST: the send fails at once.
    let dst: SocketAddr = "255.255.255.255:9".parse().unwrap();
    for _ in 0..SENDS {
        sockets.send(socket, dst, b"x".to_vec());
    }
    let (handed, handed_over) = tokio::sync::oneshot::channel();
    sockets.adopt(socket, move |adopted| {
        let _ = handed.send(adopted);
    });
    tokio::time::timeout(SOON, handed_over)
        .await
        .expect("the sends were not all tried within the wait")
        .unwrap();

    let mut reports = 0;
    while let Ok(msg) = rx.try_recv() {
        assert!(
            matches!(msg, Msg::Input(Input::SendFailed { .. })),
            "not a send failure: {msg:?}"
        );
        reports += 1;
    }
    assert!(reports > 0, "the sends did not fail");
    assert!(
        reports <= MAX_REPORTS,
        "{reports} send failures were left in the inbox after {SENDS} sends"
    );
}

/// A socket whose receives fail for a while and then work again is read
/// again: a port-unreachable fails a receive on a connected socket for each
/// datagram sent to the closed port, and once the peer opens that port its
/// datagram arrives. The failures use the socket's reports up first, so a
/// socket that reports no more is still read.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_socket_receives_again_after_its_receives_failed() {
    let closed = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let peer_addr = closed.local_addr().unwrap();
    drop(closed);

    let std_socket = bind_on("127.0.0.1:0".parse().unwrap())
        .map_err(|(_, e)| e)
        .expect("bind a loopback socket");
    std_socket.connect(peer_addr).unwrap();
    let local = std_socket.local_addr().unwrap();
    let sender = std_socket.try_clone().unwrap();

    let (datagrams, mut received) = mpsc::channel(DATAGRAM_BACKLOG);
    let (inbox, mut rx) = mpsc::unbounded_channel();
    let (_commands, outgoing) = mpsc::unbounded_channel();
    let socket = SocketId(1);
    let udp = UdpSocket::from_std(std_socket).unwrap();
    let task = tokio::spawn(run(socket, udp, outgoing, datagrams, inbox));

    let use_the_reports_up = async {
        let mut reports = 0;
        while reports < MAX_REPORTS {
            // The send itself may take the error the one before it drew, so
            // how many it takes varies.
            let _ = sender.send(b"nobody");
            tokio::time::sleep(Duration::from_millis(30)).await;
            while let Ok(msg) = rx.try_recv() {
                assert!(
                    matches!(msg, Msg::Input(Input::RecvError { socket: on, .. }) if on == socket),
                    "not a receive error: {msg:?}"
                );
                reports += 1;
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(20), use_the_reports_up)
        .await
        .expect("the receives did not fail often enough");

    let peer = tokio::net::UdpSocket::bind(peer_addr).await.unwrap();
    peer.send_to(b"in", local).await.unwrap();
    let (on, src, bytes) = tokio::time::timeout(Duration::from_secs(1), received.recv())
        .await
        .expect("the socket was not read again after its errors")
        .expect("the channel is open");
    assert_eq!((on, src), (socket, peer_addr));
    assert_eq!(bytes, b"in");
    task.abort();
}
