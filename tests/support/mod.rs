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

//! A node that answers from a script, and a clock whose sleeps advance it.

#![allow(dead_code)]

use std::sync::{Arc, Mutex};

use certcrypt::client::{BoxFuture, Clock, HttpRequest, HttpResponse, Transport, TransportError};
use certcrypt::NodeClient;
use serde_json::Value;

/// One scripted answer.
#[derive(Clone, Debug)]
pub enum Reply {
    /// No answer: the connection is refused.
    Refuse,
    /// An HTTP answer.
    Http {
        status: u16,
        body: String,
        retry_after: Option<String>,
    },
}

impl Reply {
    pub fn json(status: u16, body: Value) -> Self {
        Reply::Http {
            status,
            body: body.to_string(),
            retry_after: None,
        }
    }

    pub fn text(status: u16, body: &str) -> Self {
        Reply::Http {
            status,
            body: body.to_owned(),
            retry_after: None,
        }
    }

    pub fn pause(status: u16, retry_after: &str) -> Self {
        Reply::Http {
            status,
            body: serde_json::json!({"error": "node_restarting"}).to_string(),
            retry_after: Some(retry_after.to_owned()),
        }
    }
}

type Route = Box<dyn FnMut(&HttpRequest) -> Reply + Send>;

pub struct FakeNode {
    route: Mutex<Route>,
    pub requests: Mutex<Vec<HttpRequest>>,
    pub now: Mutex<f64>,
    pub slept: Mutex<Vec<u64>>,
    pub random: Mutex<f64>,
}

impl FakeNode {
    /// Plays `replies` in order; the last one repeats.
    pub fn scripted(replies: Vec<Reply>) -> Arc<Self> {
        let mut calls = 0usize;
        Self::routed(move |_| {
            let reply = replies[calls.min(replies.len() - 1)].clone();
            calls += 1;
            reply
        })
    }

    /// Answers each request with `route`.
    pub fn routed(route: impl FnMut(&HttpRequest) -> Reply + Send + 'static) -> Arc<Self> {
        Arc::new(Self {
            route: Mutex::new(Box::new(route)),
            requests: Mutex::new(vec![]),
            now: Mutex::new(1_000_000.0),
            slept: Mutex::new(vec![]),
            random: Mutex::new(0.0),
        })
    }

    pub fn at(self: Arc<Self>, now_ms: f64) -> Arc<Self> {
        *self.now.lock().unwrap() = now_ms;
        self
    }

    /// What the clock's random draws return: a backoff drawn at 0 never
    /// advances a fake clock.
    pub fn jitter(self: Arc<Self>, random: f64) -> Arc<Self> {
        *self.random.lock().unwrap() = random;
        self
    }

    pub fn client(self: &Arc<Self>) -> NodeClient {
        self.client_with(NodeClient::builder("http://node.test"))
    }

    pub fn client_with(self: &Arc<Self>, builder: certcrypt::NodeClientBuilder) -> NodeClient {
        builder.transport(self.clone()).clock(self.clone()).build()
    }

    pub fn calls(&self) -> usize {
        self.requests.lock().unwrap().len()
    }

    pub fn request(&self, i: usize) -> HttpRequest {
        self.requests.lock().unwrap()[i].clone()
    }

    pub fn slept(&self) -> Vec<u64> {
        self.slept.lock().unwrap().clone()
    }

    pub fn header(&self, i: usize, name: &str) -> Option<String> {
        self.request(i)
            .headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.clone())
    }

    pub fn body(&self, i: usize) -> Value {
        serde_json::from_slice(self.request(i).body.as_deref().unwrap()).unwrap()
    }
}

impl Transport for FakeNode {
    fn send(&self, request: HttpRequest) -> BoxFuture<'_, Result<HttpResponse, TransportError>> {
        let reply = (self.route.lock().unwrap())(&request);
        // Answers name the request they answer: `$REQUEST_ID` stands for its id.
        let request_id = request
            .body
            .as_deref()
            .and_then(|b| serde_json::from_slice::<Value>(b).ok())
            .and_then(|v| v["request_id"].as_str().map(str::to_owned))
            .unwrap_or_default();
        self.requests.lock().unwrap().push(request);
        Box::pin(async move {
            match reply {
                Reply::Refuse => Err(TransportError("connection refused".into())),
                Reply::Http {
                    status,
                    body,
                    retry_after,
                } => Ok(HttpResponse {
                    status,
                    body: body.replace("$REQUEST_ID", &request_id),
                    headers: retry_after
                        .map(|r| vec![("retry-after".to_owned(), r)])
                        .unwrap_or_default(),
                }),
            }
        })
    }
}

impl Clock for FakeNode {
    fn now_ms(&self) -> f64 {
        *self.now.lock().unwrap()
    }

    fn sleep(&self, ms: u64) -> BoxFuture<'_, ()> {
        self.slept.lock().unwrap().push(ms);
        *self.now.lock().unwrap() += ms as f64;
        Box::pin(async {})
    }

    fn random(&self) -> f64 {
        *self.random.lock().unwrap()
    }
}
