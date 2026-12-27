// Copyright © 2025-2026 CERTCRYPT, Inc., its affiliates or licensors. All rights reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! `wait_for_operation`: concurrent waits of one client on members of the same
//! upstream operation share their reads, and each still ends with its own
//! record.
//!
//! The clock advances only once every wait still running is asleep, so the
//! waits whose checks fall on the same instant run them together, as they do
//! when a window's members wake on its schedule.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use certcrypt::client::{BoxFuture, Clock, HttpRequest, HttpResponse, Transport, TransportError};
use certcrypt::{NodeClient, NodeError, OperationRecord, WaitOptions};
use serde_json::json;
use tokio::sync::{oneshot, Notify};

struct State {
    now: f64,
    live: usize,
    sleepers: Vec<(f64, oneshot::Sender<()>)>,
    /// (ms, operation id) of every read.
    reads: Vec<(f64, String)>,
}

impl State {
    fn advance(&mut self) {
        if self.live == 0 || self.sleepers.len() < self.live {
            return;
        }
        let next = self
            .sleepers
            .iter()
            .map(|(at, _)| *at)
            .fold(f64::INFINITY, f64::min);
        self.now = next;
        let (due, rest): (Vec<_>, Vec<_>) =
            self.sleepers.drain(..).partition(|(at, _)| *at == next);
        self.sleepers = rest;
        for (_, wake) in due {
            let _ = wake.send(());
        }
    }
}

/// A node holding `members` (operation id, upstream id). An operation reads
/// `processing` until `ready_at` (ms), then `independent_ready`. Reads listed in
/// `fail_at` (by their position in the whole log) answer HTTP 500; the read at
/// `hang_at` never answers.
struct Lockstep {
    members: Vec<(&'static str, &'static str)>,
    ready_at: f64,
    fail_at: Vec<usize>,
    hang_at: Option<usize>,
    hung: Notify,
    state: Mutex<State>,
}

impl Lockstep {
    fn new(members: &[(&'static str, &'static str)], ready_at: f64) -> Self {
        Self {
            members: members.to_vec(),
            ready_at,
            fail_at: vec![],
            hang_at: None,
            hung: Notify::new(),
            state: Mutex::new(State {
                now: 0.0,
                live: 0,
                sleepers: vec![],
                reads: vec![],
            }),
        }
    }

    fn client(self: &Arc<Self>) -> NodeClient {
        NodeClient::builder("http://node.test")
            .transport(self.clone())
            .clock(self.clone())
            .build()
    }

    fn start(&self, waits: usize) {
        self.state.lock().unwrap().live += waits;
    }

    fn finish(&self) {
        let mut state = self.state.lock().unwrap();
        state.live -= 1;
        state.advance();
    }

    /// How many reads reached the node at each instant (s).
    fn per_instant(&self) -> BTreeMap<u64, usize> {
        let mut counts = BTreeMap::new();
        for (at, _) in &self.state.lock().unwrap().reads {
            *counts.entry((*at / 1000.0) as u64).or_default() += 1;
        }
        counts
    }
}

impl Transport for Lockstep {
    fn send(&self, request: HttpRequest) -> BoxFuture<'_, Result<HttpResponse, TransportError>> {
        let op = request.url.rsplit('/').next().unwrap().to_owned();
        let (index, now) = {
            let mut state = self.state.lock().unwrap();
            let now = state.now;
            state.reads.push((now, op.clone()));
            (state.reads.len() - 1, state.now)
        };
        if self.hang_at == Some(index) {
            self.hung.notify_one();
            return Box::pin(std::future::pending());
        }
        let upstream = self.members.iter().find(|(id, _)| *id == op).unwrap().1;
        let state = if now >= self.ready_at {
            "independent_ready"
        } else {
            "processing"
        };
        let (status, body) = if self.fail_at.contains(&index) {
            (500, "{}".to_owned())
        } else {
            let body = json!({"operation_id": op, "state": {"state": state, "upstream_operation_id": upstream}});
            (200, body.to_string())
        };
        Box::pin(async move {
            Ok(HttpResponse {
                status,
                body,
                headers: vec![],
            })
        })
    }
}

impl Clock for Lockstep {
    fn now_ms(&self) -> f64 {
        self.state.lock().unwrap().now
    }

    fn sleep(&self, ms: u64) -> BoxFuture<'_, ()> {
        let (wake, woken) = oneshot::channel();
        {
            let mut state = self.state.lock().unwrap();
            let at = state.now + ms as f64;
            state.sleepers.push((at, wake));
            state.advance();
        }
        Box::pin(async move {
            let _ = woken.await;
        })
    }

    fn random(&self) -> f64 {
        0.0
    }
}

const FIVE: [(&str, &str); 5] = [
    ("A", "UP-1"),
    ("B", "UP-1"),
    ("C", "UP-1"),
    ("D", "UP-1"),
    ("E", "UP-1"),
];

fn fixed(max_attempts: u32) -> WaitOptions {
    WaitOptions {
        interval_ms: Some(1000),
        max_attempts: Some(max_attempts),
        ..Default::default()
    }
}

/// Run one wait per operation id of `ops`, all at once.
async fn wait_all(
    node: &Arc<Lockstep>,
    client: &NodeClient,
    ops: [&str; 5],
    attempts: [u32; 5],
) -> Vec<Result<OperationRecord, NodeError>> {
    node.start(5);
    let wait = |i: usize| {
        let options = fixed(attempts[i]);
        async move {
            let result = client.wait_for_operation(ops[i], &options).await;
            node.finish();
            result
        }
    };
    let (a, b, c, d, e) = tokio::join!(wait(0), wait(1), wait(2), wait(3), wait(4));
    vec![a, b, c, d, e]
}

fn counts(pairs: &[(u64, usize)]) -> BTreeMap<u64, usize> {
    pairs.iter().copied().collect()
}

const OPS: [&str; 5] = ["A", "B", "C", "D", "E"];

#[tokio::test]
async fn concurrent_waits_on_members_of_one_upstream_operation_make_one_read_per_check() {
    let node = Arc::new(Lockstep::new(&FIVE, 5000.0));
    let client = node.client();
    let results = wait_all(&node, &client, OPS, [50; 5]).await;
    // The first check of each wait is its own; then one read per check while
    // nothing changes; when the leader sees the outcome, each member reads its own.
    assert_eq!(
        node.per_instant(),
        counts(&[(0, 5), (1, 1), (2, 1), (3, 1), (4, 1), (5, 5)])
    );
    for (op, result) in OPS.iter().zip(results) {
        let record = result.unwrap();
        assert_eq!(record.operation_id, *op, "each wait returns its own record");
        assert_eq!(record.state().to_string(), "independent_ready");
    }
}

#[tokio::test]
async fn members_of_different_upstream_operations_do_not_share_reads() {
    let members = [
        ("A", "UP-1"),
        ("B", "UP-1"),
        ("C", "UP-2"),
        ("D", "UP-2"),
        ("E", "UP-3"),
    ];
    let node = Arc::new(Lockstep::new(&members, 3000.0));
    let client = node.client();
    wait_all(&node, &client, OPS, [50; 5]).await;
    assert_eq!(
        node.per_instant(),
        counts(&[(0, 5), (1, 3), (2, 3), (3, 5)])
    );
}

#[tokio::test]
async fn when_the_leaders_read_fails_another_wait_reads_in_its_place() {
    let mut lockstep = Lockstep::new(&FIVE, 5000.0);
    lockstep.fail_at = vec![6]; // the shared read at +2 s
    let node = Arc::new(lockstep);
    let client = node.client();
    let results = wait_all(&node, &client, OPS, [50; 5]).await;
    assert_eq!(
        node.per_instant(),
        counts(&[(0, 5), (1, 1), (2, 2), (3, 1), (4, 1), (5, 5)])
    );
    assert!(results
        .into_iter()
        .all(|r| r.unwrap().state().to_string() == "independent_ready"));
}

#[tokio::test]
async fn when_two_shared_reads_fail_in_one_check_the_waits_still_read() {
    let mut lockstep = Lockstep::new(&FIVE, 5000.0);
    lockstep.fail_at = vec![6, 7];
    let node = Arc::new(lockstep);
    let client = node.client();
    let results = wait_all(&node, &client, OPS, [50; 5]).await;
    let mut per_instant = node.per_instant();
    // Two failed reads, then either one more read the others share or one read
    // per remaining wait: which depends on the order the waits resume in.
    let at_two = per_instant.remove(&2).unwrap();
    assert!((3..=5).contains(&at_two), "{at_two} reads at +2 s");
    assert_eq!(
        per_instant,
        counts(&[(0, 5), (1, 1), (3, 1), (4, 1), (5, 5)])
    );
    assert!(results
        .into_iter()
        .all(|r| r.unwrap().state().to_string() == "independent_ready"));
}

#[tokio::test]
async fn each_wait_keeps_its_own_bounds() {
    let node = Arc::new(Lockstep::new(&FIVE, 5000.0));
    let client = node.client();
    let mut results = wait_all(&node, &client, OPS, [2, 50, 50, 50, 50]).await;
    let short = results.remove(0).unwrap_err();
    assert!(short.to_string().contains("did not reach a terminal state"));
    assert!(results
        .into_iter()
        .all(|r| r.unwrap().state().to_string() == "independent_ready"));
    assert_eq!(
        node.per_instant(),
        counts(&[(0, 5), (1, 1), (2, 1), (3, 1), (4, 1), (5, 4)])
    );
}

#[tokio::test]
async fn a_leader_dropped_mid_read_hands_over_to_the_others() {
    let mut lockstep = Lockstep::new(&FIVE, 5000.0);
    lockstep.hang_at = Some(6); // the shared read at +2 s never answers
    let node = Arc::new(lockstep);
    let client = node.client();
    node.start(5);
    let wait = |i: usize| {
        let (node, client) = (&node, &client);
        async move {
            let options = fixed(50);
            let result = if i == 0 {
                // The leader's caller gives up on it while its read hangs, one
                // turn after the others have started waiting on that read.
                tokio::select! {
                    result = client.wait_for_operation(OPS[i], &options) => Some(result),
                    () = async {
                        node.hung.notified().await;
                        tokio::task::yield_now().await;
                    } => None,
                }
            } else {
                Some(client.wait_for_operation(OPS[i], &options).await)
            };
            node.finish();
            result
        }
    };
    let (a, b, c, d, e) = tokio::join!(wait(0), wait(1), wait(2), wait(3), wait(4));
    assert!(a.is_none(), "the leader's wait was dropped");
    for result in [b, c, d, e] {
        assert_eq!(
            result.unwrap().unwrap().state().to_string(),
            "independent_ready"
        );
    }
    // The hung read and the one that replaced it; then one read per check.
    assert_eq!(
        node.per_instant(),
        counts(&[(0, 5), (1, 1), (2, 2), (3, 1), (4, 1), (5, 4)])
    );
}

#[test]
fn a_wait_can_run_on_any_thread() {
    fn assert_send<T: Send>(_: &T) {}
    let client = NodeClient::new("http://node.test");
    let options = fixed(1);
    let wait = client.wait_for_operation("A", &options);
    assert_send(&wait);
}
