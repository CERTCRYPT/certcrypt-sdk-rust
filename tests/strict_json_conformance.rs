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

//! Strict JSON parsing against the `strict-json` family.

mod common;

use certcrypt::strict_json::strict_json_parse;

#[test]
fn every_strict_json_case_has_its_expected_outcome() {
    let Some(v) = common::load("strict-json") else {
        return;
    };
    let cases = common::arr(&v, "cases");
    assert!(!cases.is_empty());
    for case in cases {
        let got = strict_json_parse(common::s(case, "json_text"));
        match common::s(case, "expected") {
            "ACCEPT" | "ACCEPTED" => assert!(got.is_ok(), "{}: {:?}", common::s(case, "name"), got),
            "REJECTED" => assert!(got.is_err(), "{}: accepted", common::s(case, "name")),
            other => panic!("unknown expectation {other}"),
        }
    }
}

#[test]
fn a_byte_order_mark_is_refused() {
    assert!(strict_json_parse("\u{feff}{}").is_err());
}
