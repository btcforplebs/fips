//! The pause a receive loop takes after a failed receive, on tokio's paused
//! clock.

use super::*;

/// The pause `failed` asks for now, in milliseconds, waited out.
async fn paused_for(pause: &mut RecvPause) -> u128 {
    let from = Instant::now();
    let until = pause.failed();
    tokio::time::sleep_until(until).await;
    (until - from).as_millis()
}

#[tokio::test(start_paused = true)]
async fn failures_straight_after_one_another_double_the_pause_up_to_its_bound() {
    let mut pause = RecvPause::new();
    let mut waits = Vec::new();
    for _ in 0..7 {
        waits.push(paused_for(&mut pause).await);
    }
    assert_eq!(waits, [10, 20, 40, 80, 160, 250, 250]);
}

#[tokio::test(start_paused = true)]
async fn a_failure_the_receive_had_waited_for_starts_the_pause_over() {
    let mut pause = RecvPause::new();
    for _ in 0..7 {
        paused_for(&mut pause).await;
    }
    tokio::time::sleep(RECV_PAUSE).await;
    assert_eq!(paused_for(&mut pause).await, 10);
    assert_eq!(paused_for(&mut pause).await, 20);
}
