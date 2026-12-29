use serde_json::Value;

use std::path::Path;

use payment_channels::event_engine::EventDiscriminator;
use payment_channels::events::{Opened, PayoutRedirected};

fn committed_idl() -> Value {
    serde_json::from_str(include_str!("../idl/payment_channels.json")).expect("parse committed IDL")
}

fn instruction<'a>(idl: &'a Value, name: &str) -> &'a Value {
    idl.pointer("/program/instructions")
        .and_then(Value::as_array)
        .expect("instructions")
        .iter()
        .find(|node| node["name"] == name)
        .unwrap_or_else(|| panic!("missing instruction {name}"))
}

fn instruction_account<'a>(instruction: &'a Value, name: &str) -> &'a Value {
    instruction["accounts"]
        .as_array()
        .expect("instruction accounts")
        .iter()
        .find(|node| node["name"] == name)
        .unwrap_or_else(|| panic!("missing account {name}"))
}

#[test]
fn distribute_keeps_dynamic_recipient_token_account_tail() {
    let idl = committed_idl();
    let remaining = instruction(&idl, "distribute")["remainingAccounts"]
        .as_array()
        .expect("distribute remaining accounts");

    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0]["kind"], "instructionRemainingAccountsNode");
    assert_eq!(remaining[0]["isWritable"], true);
    assert_eq!(remaining[0]["isSigner"], false);
    assert_eq!(remaining[0]["value"]["kind"], "argumentValueNode");
    assert_eq!(remaining[0]["value"]["name"], "recipientTokenAccounts");
}

#[test]
fn open_self_program_defaults_to_declared_program_id() {
    let idl = committed_idl();
    let open = instruction(&idl, "open");
    let self_program = instruction_account(open, "selfProgram");

    assert_eq!(self_program["defaultValue"]["kind"], "publicKeyValueNode");
    assert_eq!(
        self_program["defaultValue"]["publicKey"],
        idl["program"]["publicKey"]
    );
}

fn events(idl: &Value) -> &Vec<Value> {
    idl.pointer("/program/events")
        .and_then(Value::as_array)
        .expect("events")
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn camel_to_snake(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        if c.is_ascii_uppercase() {
            out.push('_');
        }
        out.push(c.to_ascii_lowercase());
    }
    out
}

/// The committed IDL must declare every emitted event.
#[test]
fn committed_idl_declares_all_emitted_events() {
    let idl = committed_idl();
    let mut names: Vec<&str> = events(&idl)
        .iter()
        .map(|e| e["name"].as_str().expect("event name"))
        .collect();
    names.sort_unstable();
    assert_eq!(names, ["opened", "payoutRedirected"]);
    for event in events(&idl) {
        assert_eq!(event["kind"], "eventNode");
        assert_eq!(
            event["data"]["kind"], "hiddenPrefixTypeNode",
            "event data must follow the nodes-from-anchor convention"
        );
    }
}

/// Pins the hex literals hardcoded in the `#[codama(discriminator(...))]`
/// attributes to the `anchor_event_disc!`-computed program constants.
#[test]
fn idl_event_discriminators_match_program_constants() {
    let idl = committed_idl();
    // New events must be added to this list so their attribute hex stays pinned.
    for (name, disc) in [
        ("opened", <Opened as EventDiscriminator>::DISCRIMINATOR),
        (
            "payoutRedirected",
            <PayoutRedirected as EventDiscriminator>::DISCRIMINATOR,
        ),
    ] {
        let event = events(&idl)
            .iter()
            .find(|e| e["name"] == name)
            .unwrap_or_else(|| panic!("missing event {name}"));
        let discriminators = event["discriminators"].as_array().expect("discriminators");
        assert_eq!(
            discriminators.len(),
            1,
            "{name}: expected one discriminator"
        );
        let node = &discriminators[0];
        assert_eq!(node["kind"], "constantDiscriminatorNode");
        assert_eq!(node["offset"], 0);
        assert_eq!(node["constant"]["value"]["encoding"], "base16");
        assert_eq!(
            node["constant"]["value"]["data"],
            hex(&disc),
            "{name}: discriminator drifted from anchor_event_disc!"
        );
        // The hidden prefix on the event data carries the same constant.
        assert_eq!(event["data"]["prefix"][0]["value"]["data"], hex(&disc));
    }
}

/// Pins the mirror: event types must stay in definedTypes so the renderers
/// keep generating client types for them.
#[test]
fn idl_event_types_remain_in_defined_types() {
    let idl = committed_idl();
    let types: Vec<&str> = idl
        .pointer("/program/definedTypes")
        .and_then(Value::as_array)
        .expect("definedTypes")
        .iter()
        .map(|t| t["name"].as_str().expect("type name"))
        .collect();
    for name in ["opened", "payoutRedirected"] {
        assert!(
            types.contains(&name),
            "definedTypes lost {name}, the normalizeEvents mirror regressed"
        );
    }
}

/// Only inspect V1 account destructuring. A payload parser can bind trailing
/// bytes, and `process_typed` can use a different shape in the same module.
fn v1_account_pattern(source: &str) -> Option<&str> {
    source
        .split("fn ")
        .filter(|body| body.starts_with("try_from(") || body.starts_with("process("))
        .flat_map(|body| body.split("let [").skip(1))
        .filter_map(|binding| binding.split_once(']'))
        .find_map(|(pattern, rhs)| {
            rhs.trim_start()
                .starts_with("= accounts")
                .then_some(pattern)
        })
}

/// Locks the invariant the enforce-fixed-account-shapes script rests on:
/// V1 handlers with dynamic-tail destructuring (`@ ..`) mirror the IDL.
/// Hooked variants share handlers but append explicitly privileged callback metas.
#[test]
fn dynamic_tail_handlers_match_idl_remaining_accounts() {
    let idl = committed_idl();
    let src_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/instructions");
    let instructions = idl
        .pointer("/program/instructions")
        .and_then(Value::as_array)
        .expect("instructions");
    for ix in instructions {
        let name = ix["name"].as_str().expect("instruction name");
        if name.ends_with("WithHooks") {
            continue;
        }
        let path = src_dir.join(format!("{}.rs", camel_to_snake(name)));
        let source = std::fs::read_to_string(path)
            .unwrap_or_else(|e| panic!("missing V1 handler for {name}: {e}"));
        let pattern = v1_account_pattern(&source)
            .unwrap_or_else(|| panic!("missing V1 account pattern for {name}"));
        let has_tail = ix["remainingAccounts"]
            .as_array()
            .is_some_and(|tail| !tail.is_empty());
        assert_eq!(pattern.contains(".."), has_tail, "{name} remainingAccounts");
    }

    for name in [
        "openWithHooks",
        "topUpWithHooks",
        "distributeWithHooks",
        "withdrawPayerWithHooks",
    ] {
        let ix = instruction(&idl, name);
        let tails = ix.get("remainingAccounts").and_then(Value::as_array);
        assert_eq!(
            tails.map_or(0, Vec::len),
            usize::from(name == "distributeWithHooks"),
            "only distribution declares an address-only recipient tail; hooks use explicit metas"
        );
    }
}
