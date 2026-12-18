//! Decides which incoming calls are worth our cycles.
//!
//! Every accepted message costs cycles, also if the called method returns an error right away.
//! Messages refused by `inspect_message` are free. The checks in this module are only there to save
//! cycles: other canisters and a single malicious node can skip them, so every method still has to
//! validate its caller and its arguments on its own.

use crate::env::{config::CONFIG, post::PostId, Blob, Realm, RealmId, State};
use candid::{de::DecoderConfig, utils::decode_args_with_config, Principal};

const KB: usize = 1024;

/// Enough for all methods that don't transfer any content.
pub const DEFAULT_ARGUMENT_SIZE: usize = 4 * KB;

/// Read-only methods. They are free if called as queries, but are not supposed to be executed as
/// updates, because the canister would have to pay for it.
pub const QUERIES: &[&str] = &[
    "all_realms",
    "balances",
    "check_invite",
    "config",
    "distribution",
    "donors",
    "get_dev_nomination",
    "hot_posts",
    "hot_realm_posts",
    "http_request",
    "invites",
    "journal",
    "last_posts",
    "logs",
    "personal_feed",
    "posts",
    "posts_by_tags",
    "proposal",
    "proposals",
    "realm_search",
    "realms",
    "realms_data",
    "realms_posts",
    "recent_tags",
    "recovery_state",
    "rewarded_posts",
    "search",
    "stable_mem_read",
    "stats",
    "tags_cost",
    "thread",
    "tokens_to_mint",
    "transaction",
    "transactions",
    "user",
    "user_posts",
    "user_tags",
    "users",
    "validate_username",
];

/// Methods for everyone, including visitors who are not signed in. The token standards expect that
/// wallets can call their queries as updates too, in order to get certified answers.
const PUBLIC_METHODS: &[&str] = &[
    "get_transactions",
    "http_request_update",
    "icrc10_supported_standards",
    "icrc1_balance_of",
    "icrc1_decimals",
    "icrc1_fee",
    "icrc1_metadata",
    "icrc1_minting_account",
    "icrc1_name",
    "icrc1_supported_standards",
    "icrc1_symbol",
    "icrc1_total_supply",
    "icrc21_canister_call_consent_message",
    "icrc2_allowance",
    "icrc3_get_archives",
    "icrc3_get_blocks",
    "icrc3_get_tip_certificate",
    "icrc3_get_transactions",
    "icrc3_supported_block_types",
];

/// Methods for everyone who is signed in, but doesn't necessarily have an account.
const SIGNED_IN_METHODS: &[&str] = &[
    // The site calls `update_user` and `update_user_settings` immediately after `create_user`. A
    // message is checked by a single node and this node may not know the new account yet.
    "create_user",
    "update_user",
    "update_user_settings",
    "icrc1_transfer",
    "icrc2_approve",
    "icrc2_transfer_from",
    "link_cold_wallet",
    "mint_credits",
    "unlink_cold_wallet",
];

const CONTROLLER_METHODS: &[&str] = &["backup", "force_emergency_upgrade", "prod_release"];

#[cfg(feature = "dev")]
const DEV_METHODS: &[&str] = &[
    "check",
    "chores",
    "clear_buckets",
    "create_test_user",
    "make_arbiter",
    "migrate",
    "replace_user_principal",
    "reset",
    "stable_mem_write",
    "stable_to_heap",
    "weekly_chores",
];

/// Returns the size of the largest argument a method can reasonably get.
fn max_argument_size(method: &str) -> usize {
    match method {
        // Only limited by the maximal message size.
        "add_post" | "edit_post" | "propose_release" | "set_emergency_release" => usize::MAX,
        // All versions of the post
        "delete_post" => 1300 * KB,
        "add_post_blob" => CONFIG.max_blob_size_bytes + KB,
        "set_avatar" => CONFIG.max_avatar_size_bytes + KB,
        // Unicode characters can have a size of multiple bytes.
        "add_post_data" => 4 * CONFIG.max_post_length + 8 * KB,
        "propose_add_realm_controller"
        | "propose_funding"
        | "propose_icp_transfer"
        | "propose_reward" => 8 * CONFIG.max_post_length,
        "create_realm" | "edit_realm" => 2 * CONFIG.max_realm_logo_len,
        "http_request_update" => 16 * KB,
        "realm_clean_up" | "report" => 4 * CONFIG.max_report_length + KB,
        _ => DEFAULT_ARGUMENT_SIZE,
    }
}

/// Tells if an ingress message should be accepted.
pub fn accepts(
    state: &State,
    method: &str,
    caller: Principal,
    caller_is_controller: bool,
    argument_size: usize,
) -> bool {
    #[cfg(feature = "dev")]
    if DEV_METHODS.contains(&method) {
        return true;
    }

    if QUERIES.contains(&method) || argument_size > max_argument_size(method) {
        return false;
    }
    if PUBLIC_METHODS.contains(&method) {
        return true;
    }
    if caller == Principal::anonymous() {
        return false;
    }
    if SIGNED_IN_METHODS.contains(&method) {
        return true;
    }
    if CONTROLLER_METHODS.contains(&method) {
        return caller_is_controller;
    }

    let Some(user) = state.principal_to_user(caller) else {
        return false;
    };
    match method {
        "propose_release" | "set_emergency_release" => user.arbiter && user.dev,
        _ if argument_size <= DEFAULT_ARGUMENT_SIZE || user.arbiter => true,
        "propose_add_realm_controller"
        | "propose_funding"
        | "propose_icp_transfer"
        | "propose_reward" => false,
        _ => user.can_upload(argument_size),
    }
}

/// Same limit as in the code generated by the `update` macro.
///
/// Unknown parts of an argument are skipped, but this can take a lot of time even if the argument is
/// tiny: a list of empty values doesn't need any space, no matter how long it is.
pub fn decoder_config() -> DecoderConfig {
    let mut config = DecoderConfig::new();
    config.set_skipping_quota(10_000);
    config
}

/// Tells if the method can decode its argument. If it can't, the method traps and that would revert
/// everything, including the counter of unpaid uploads.
pub fn can_decode(method: &str, argument: &[u8]) -> bool {
    type Blobs = Vec<(String, Blob)>;

    let config = decoder_config();

    match method {
        "add_post" => decode_args_with_config::<(
            String,
            Blobs,
            Option<PostId>,
            Option<RealmId>,
            Option<Blob>,
        )>(argument, &config)
        .is_ok(),
        "add_post_blob" => decode_args_with_config::<(String, Blob)>(argument, &config).is_ok(),
        "add_post_data" => {
            decode_args_with_config::<(String, Option<RealmId>, Option<Blob>)>(argument, &config)
                .is_ok()
        }
        "edit_post" => decode_args_with_config::<(PostId, String, Blobs, String, Option<RealmId>)>(
            argument, &config,
        )
        .is_ok(),
        "set_avatar" => decode_args_with_config::<(Blob,)>(argument, &config).is_ok(),
        "create_realm" | "edit_realm" => {
            serde_json::from_slice::<(RealmId, Realm)>(argument).is_ok()
        }
        "delete_post" => serde_json::from_slice::<(PostId, Vec<String>)>(argument).is_ok(),
        _ => true,
    }
}

/// All public keys that Internet Identity creates for its users start with these bytes: they are
/// canister signature keys (OID 1.3.6.1.4.1.56387.1.2) of the canister rdmx6-jaaaa-aaaaa-aaadq-cai,
/// followed by a seed with a length of 32 bytes.
const II_PUBLIC_KEY_PREFIX: &[u8] =
    b"\x30\x3c\x30\x0c\x06\x0a\x2b\x06\x01\x04\x01\x83\xb8\x43\x01\x02\x03\x2c\x00\
      \x0a\x00\x00\x00\x00\x00\x00\x00\x07\x01\x01";
const II_PUBLIC_KEY_LENGTH: usize = 62;

/// Tells if the caller signed in with Internet Identity. Everyone can create as many plain keys as
/// they want, but these keys can only be used with a signature of the Internet Identity canister.
pub fn uses_internet_identity(caller: Principal, public_key: &str) -> bool {
    hex::decode(public_key)
        .map(|key| {
            key.len() == II_PUBLIC_KEY_LENGTH
                && key.starts_with(II_PUBLIC_KEY_PREFIX)
                && Principal::self_authenticating(&key) == caller
        })
        .unwrap_or_default()
}

/// Stops the execution if the method wasn't called as a query. Contrary to `inspect_message`, this
/// also covers the calls from other canisters.
pub fn query_only() {
    #[cfg(not(test))]
    if ic_cdk::api::in_replicated_execution() {
        ic_cdk::trap("this method can only be called as a query");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::env::tests::{create_user, pr};

    fn exported_methods(source: &str, prefix: &str) -> Vec<String> {
        source
            .split(prefix)
            .skip(1)
            .map(|rest| rest.split('"').next().unwrap().to_string())
            .collect()
    }

    // Returns the names of functions following the given attribute.
    fn functions_with_attribute(source: &str, attribute: &str) -> Vec<String> {
        source
            .split(attribute)
            .skip(1)
            .map(|rest| {
                rest.split("fn ")
                    .nth(1)
                    .unwrap()
                    .split('(')
                    .next()
                    .unwrap()
                    .to_string()
            })
            .collect()
    }

    #[test]
    fn test_internet_identity_keys() {
        // Same layout as in the official library, see `CanisterSigPublicKey::to_der` in
        // https://github.com/dfinity/ic-canister-sig-creation
        let key = |canister_id: &str, seed: &[u8]| {
            let canister_id = Principal::from_text(canister_id).unwrap();
            let mut raw_key = vec![canister_id.as_slice().len() as u8];
            raw_key.extend(canister_id.as_slice());
            raw_key.extend(seed);
            let mut key = vec![0x30, 17 + raw_key.len() as u8];
            key.extend(b"\x30\x0c\x06\x0a\x2b\x06\x01\x04\x01\x83\xb8\x43\x01\x02");
            key.extend([0x03, 1 + raw_key.len() as u8, 0x00]);
            key.extend(raw_key);
            key
        };
        // the example of the library
        assert_eq!(
            hex::encode(key("rwlgt-iiaaa-aaaaa-aaaaa-cai", &[42, 72, 44])),
            "301f300c060a2b0601040183b8430102030f000a000000000000000001012a482c"
        );

        let caller = |key: &[u8]| Principal::self_authenticating(key);
        let accepted = |key: &[u8]| uses_internet_identity(caller(key), &hex::encode(key));

        let valid_key = key("rdmx6-jaaaa-aaaaa-aaadq-cai", &[7; 32]);
        assert_eq!(valid_key.len(), 62);
        assert!(accepted(&valid_key));

        // the key has to belong to the caller
        let other_key = key("rdmx6-jaaaa-aaaaa-aaadq-cai", &[8; 32]);
        for other_caller in [caller(&other_key), pr(1), Principal::anonymous()] {
            assert!(!uses_internet_identity(
                other_caller,
                &hex::encode(&valid_key)
            ));
        }

        // keys of other canisters
        assert!(!accepted(&key("rwlgt-iiaaa-aaaaa-aaaaa-cai", &[7; 32])));
        assert!(!accepted(&key("bpqth-gaaaa-aaaaj-qntfq-cai", &[7; 32])));
        // wrong seeds
        for length in [0, 31, 33, 100] {
            assert!(!accepted(&key(
                "rdmx6-jaaaa-aaaaa-aaadq-cai",
                &vec![7; length]
            )));
        }
        // a plain Ed25519 key
        let mut plain_key = hex::decode("302a300506032b6570032100").unwrap();
        plain_key.extend([7; 32]);
        assert!(!accepted(&plain_key));
        // no key at all
        for text in [
            "",
            "30",
            "xyz",
            &hex::encode(&valid_key).to_uppercase()[1..],
        ] {
            assert!(!uses_internet_identity(caller(&valid_key), text));
        }
    }

    #[test]
    fn test_every_query_is_protected() {
        let queries = include_str!("queries.rs");
        let mut methods = exported_methods(queries, "#[export_name = \"canister_query ");
        assert!(methods.len() > 30);
        methods.extend(functions_with_attribute(queries, "\n#[query]\n"));
        methods.extend(functions_with_attribute(
            include_str!("http.rs"),
            "\n#[ic_cdk_macros::query]\n",
        ));

        for method in &methods {
            assert!(
                QUERIES.contains(&method.as_str()),
                "{} is missing in QUERIES",
                method
            );
        }
        for method in QUERIES {
            assert!(
                methods.contains(&method.to_string()),
                "{} is not a query",
                method
            );
        }

        // all of them have to check how they were called
        for source in [queries, include_str!("http.rs")] {
            for part in source
                .split("\n#[export_name = \"canister_query ")
                .skip(1)
                .chain(source.split("\n#[query]\n").skip(1))
                .chain(source.split("\n#[ic_cdk_macros::query]\n").skip(1))
            {
                let body = part.split_once(" {\n").unwrap().1;
                assert!(
                    body.trim_start().starts_with("query_only();"),
                    "query_only() is missing in {}",
                    part.lines().next().unwrap()
                );
            }
        }
    }

    #[test]
    fn test_token_queries_are_public() {
        let methods = functions_with_attribute(include_str!("updates.rs"), "\n#[query]\n");
        assert!(methods.len() > 15);
        for method in methods {
            assert!(
                PUBLIC_METHODS.contains(&method.as_str()),
                "{} has to be public",
                method
            );
        }
    }

    #[test]
    fn test_gate() {
        let state = &mut State::default();
        let anonymous = Principal::anonymous();
        let (user, arbiter, stranger) = (pr(1), pr(2), pr(3));
        create_user(state, user);
        let arbiter_id = create_user(state, arbiter);
        state.users.get_mut(&arbiter_id).unwrap().arbiter = true;

        // queries are never executed as updates, not even for controllers
        for method in QUERIES {
            for caller in [anonymous, user, arbiter, stranger] {
                assert!(!accepts(state, method, caller, true, 1));
            }
        }

        for (method, expected) in [
            // (anonymous, stranger, user, arbiter)
            ("http_request_update", (true, true, true, true)),
            ("icrc1_balance_of", (true, true, true, true)),
            ("create_user", (false, true, true, true)),
            ("update_user", (false, true, true, true)),
            ("update_user_settings", (false, true, true, true)),
            ("mint_credits", (false, true, true, true)),
            ("icrc1_transfer", (false, true, true, true)),
            ("add_post", (false, false, true, true)),
            ("add_post_blob", (false, false, true, true)),
            ("withdraw_rewards", (false, false, true, true)),
            ("vote_on_proposal", (false, false, true, true)),
            ("backup", (false, false, false, false)),
            ("propose_release", (false, false, false, false)),
            ("unknown_method", (false, false, true, true)),
        ] {
            assert_eq!(
                (
                    accepts(state, method, anonymous, false, 100),
                    accepts(state, method, stranger, false, 100),
                    accepts(state, method, user, false, 100),
                    accepts(state, method, arbiter, false, 100),
                ),
                expected,
                "{method}"
            );
        }

        assert!(accepts(state, "backup", stranger, true, 1));
        assert!(accepts(state, "prod_release", stranger, true, 1));

        // releases need an arbiter with the dev status
        let release_size = 1_900_000;
        assert!(!accepts(
            state,
            "propose_release",
            arbiter,
            false,
            release_size
        ));
        state.users.get_mut(&arbiter_id).unwrap().dev = true;
        assert!(accepts(
            state,
            "propose_release",
            arbiter,
            false,
            release_size
        ));
        assert!(accepts(
            state,
            "set_emergency_release",
            arbiter,
            false,
            release_size
        ));

        // argument sizes
        assert!(accepts(state, "add_post", user, false, 1_900_000));
        assert!(accepts(
            state,
            "add_post_blob",
            user,
            false,
            CONFIG.max_blob_size_bytes + 100
        ));
        assert!(!accepts(
            state,
            "add_post_blob",
            user,
            false,
            CONFIG.max_blob_size_bytes + 10 * KB
        ));
        assert!(!accepts(
            state,
            "http_request_update",
            anonymous,
            false,
            100 * KB
        ));
        assert!(!accepts(state, "create_user", stranger, false, 5 * KB));
        assert!(!accepts(state, "react", user, false, 5 * KB));
        // the longest reason of a report, even if each character needs 4 bytes
        let report_size = 4 * CONFIG.max_report_length + 100;
        assert!(accepts(state, "report", user, false, report_size));
        assert!(!accepts(state, "report", user, false, 2 * report_size));

        // long texts of proposals
        assert!(accepts(state, "propose_funding", user, false, KB));
        assert!(!accepts(state, "propose_funding", user, false, 10 * KB));
        assert!(accepts(state, "propose_funding", arbiter, false, 10 * KB));
    }

    #[test]
    fn test_unpaid_uploads() {
        let state = &mut State::default();
        let user = pr(1);
        create_user(state, user);
        let size = 1_900_000;

        let mut uploads = 0;
        while accepts(state, "edit_post", user, false, size) {
            state.count_upload(user, size).unwrap();
            uploads += 1;
            assert!(uploads < 100);
        }
        assert!(uploads > 20);

        // large arguments are refused even if the message was accepted somehow
        assert!(state.count_upload(user, size).is_err());

        // everything else still works
        assert!(accepts(state, "react", user, false, 100));
        assert!(accepts(state, "add_post", user, false, 1000));

        // paid uploads are not limited
        for _ in 0..=uploads {
            state.settle_upload(user, size);
        }
        for _ in 0..1000 {
            assert!(accepts(state, "add_post", user, false, size));
            state.count_upload(user, size).unwrap();
            state.settle_upload(user, size);
        }

        // unknown callers can't upload anything
        assert!(state.count_upload(pr(2), 1).is_err());
    }
}
