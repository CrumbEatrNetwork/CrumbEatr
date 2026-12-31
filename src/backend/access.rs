//! Decides which incoming calls are worth our cycles.
//!
//! Every accepted message costs cycles, also if the called method returns an error right away.
//! Messages refused by `inspect_message` are free. The checks in this module are only there to save
//! cycles: other canisters and a single malicious node can skip `inspect_message`, so every method
//! still has to validate its caller and its arguments on its own.
//!
//! The methods with Candid arguments repeat the checks in their guard (`candid_guard`), because
//! their arguments are decoded before the code of the method starts. This is the only place where
//! calls from other canisters are checked before they get expensive.

use crate::env::{config::CONFIG, post::PostId, Blob, Realm, RealmId, State};
use binrw::BinRead;
use candid::{
    binary_parser::Header,
    de::DecoderConfig,
    types::{Type, TypeInner},
    utils::decode_args_with_config,
    Principal,
};

const KB: usize = 1024;

/// Enough for all methods that don't transfer any content.
pub const DEFAULT_ARGUMENT_SIZE: usize = 4 * KB;

/// Enough for every call of the token standards: a transfer with all optional fields takes about
/// 350 bytes. See `is_cheap_to_decode` for the reason to keep it small.
const TOKEN_ARGUMENT_SIZE: usize = 2 * KB;

/// A device's hash and a yes or no.
pub const DEVICE_ARGUMENT_SIZE: usize = 128;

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

/// The methods of the token standards are the only ones that take numbers of arbitrary size.
fn is_token_method(method: &str) -> bool {
    method.starts_with("icrc") || method == "get_transactions"
}

/// Returns the size of the largest argument a method can reasonably get.
fn max_argument_size(method: &str) -> usize {
    match method {
        _ if is_token_method(method) => TOKEN_ARGUMENT_SIZE,
        // Only limited by the maximal message size.
        "add_post" | "edit_post" | "propose_release" | "set_emergency_release" => usize::MAX,
        // All versions of the post
        "delete_post" => 1300 * KB,
        "add_post_blob" => CONFIG.max_blob_size_bytes + KB,
        "push_device" => DEVICE_ARGUMENT_SIZE,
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

/// A Candid message starts with the definitions of the types it uses. The arguments of our methods
/// need 8 of them at most, see `test_type_definitions`.
const MAX_TYPE_DEFINITIONS: u64 = 64;

/// Returns the number of type definitions a Candid message announces: the first number after the
/// magic bytes, where the decoder reads it too. Everything that is not a plain number below 2^14 is
/// reported as too many.
fn type_definitions(argument: &[u8]) -> u64 {
    match argument.get(4..).unwrap_or_default() {
        [first, ..] if first & 0x80 == 0 => *first as u64,
        [first, second, ..] if second & 0x80 == 0 => (first & 0x7f) as u64 | (*second as u64) << 7,
        _ => u64::MAX,
    }
}

/// Tells if a Candid message announces numbers of arbitrary size (`nat` or `int`).
///
/// The types are read by the parser of the decoder itself, so both always agree on them. Messages
/// with a broken header are reported as well: no method can decode them anyway.
fn announces_big_numbers(argument: &[u8]) -> bool {
    let Ok(header) = Header::read_le_args(&mut std::io::Cursor::new(argument), (None,)) else {
        return true;
    };
    let Ok((types, arguments)) = header.to_types() else {
        return true;
    };
    let big = |ty: &Type| matches!(ty.as_ref(), TypeInner::Nat | TypeInner::Int);
    // A type of the header never contains another one directly: it refers to it by its number.
    arguments.iter().any(big)
        || types.0.values().any(|ty| match ty.as_ref() {
            TypeInner::Opt(ty) | TypeInner::Vec(ty) => big(ty),
            TypeInner::Record(fields) | TypeInner::Variant(fields) => {
                fields.iter().any(|field| big(&field.ty))
            }
            TypeInner::Func(function) => function.args.iter().chain(&function.rets).any(big),
            _ => false,
        })
}

/// Tells if decoding the argument of a method costs about as much as sending it, at most. Has to
/// hold for every call that costs cycles.
///
/// A method with Candid arguments decodes them before its own code starts and before any limit of
/// the decoder applies. Two things can make this far more expensive than the message was for its
/// sender, up to the instruction limit of a call:
/// - Every type definition takes about 100,000 instructions, for two bytes in the message.
/// - A number of arbitrary size (`nat` or `int`) takes time proportional to the square of its
///   length, also if the method doesn't expect it and only skips it. None of our own types uses
///   such numbers. The token standards do: their methods get small arguments only, see
///   `TOKEN_ARGUMENT_SIZE`.
///
/// Everything else in a message is decoded or skipped for less than the sender paid for it.
pub fn is_cheap_to_decode(method: &str, argument: &[u8]) -> bool {
    // The other methods take JSON.
    if !argument.starts_with(b"DIDL") {
        return true;
    }
    type_definitions(argument) <= MAX_TYPE_DEFINITIONS
        && (is_token_method(method) || !announces_big_numbers(argument))
}

/// Decides if a method with Candid arguments runs at all. Such a method decodes its arguments before
/// its own code starts, and the only thing that runs earlier is this guard. Calls from users were
/// already checked by `inspect_message`, calls from other canisters never get there, so this is
/// where they meet the same rules.
pub fn check_call(
    state: &State,
    method: &str,
    caller: Principal,
    caller_is_controller: bool,
    argument: &[u8],
) -> Result<(), String> {
    if QUERIES.contains(&method) {
        return Err("this method can only be called as a query".into());
    }
    if accepts(state, method, caller, caller_is_controller, argument.len())
        && is_cheap_to_decode(method, argument)
    {
        Ok(())
    } else {
        Err("the caller or the argument is not accepted by this method".into())
    }
}

/// The guard of a method exported with the `query` or `update` macro, defined with `candid_guard!`.
pub fn candid_guard(method: &str) -> Result<(), String> {
    use ic_cdk::api::{call, in_replicated_execution, is_controller};

    // Plain queries don't cost anything.
    if !in_replicated_execution() {
        return Ok(());
    }
    let caller = ic_cdk::caller();
    let checked = crate::read(|state| {
        check_call(
            state,
            method,
            caller,
            is_controller(&caller),
            &call::arg_data_raw(),
        )
    });
    // A refused call leaves nothing behind, like a call the decoder refuses: a trap also takes back
    // the memory that reading the argument has taken.
    if let Err(reason) = checked {
        ic_cdk::trap(&reason);
    }
    Ok(())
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

    // The methods exported with the `query` and `update` macros of a source file: the name of the
    // macro and the name of the method. Every one of them has to come with a guard of its own.
    fn candid_methods(source: &str) -> Vec<(&str, &str)> {
        let lines: Vec<&str> = source.lines().collect();
        let compact: String = source.split_whitespace().collect();
        let mut methods = Vec::new();
        for (i, line) in lines.iter().enumerate() {
            let Some(attribute) = line.strip_prefix("#[") else {
                continue;
            };
            let attribute = attribute
                .trim_start_matches("ic_cdk_macros::")
                .trim_start_matches("ic_cdk::");
            let Some(kind) = ["query", "update"].iter().copied().find(|kind| {
                attribute
                    .strip_prefix(kind)
                    .map(|rest| rest.starts_with(']') || rest.starts_with('('))
                    .unwrap_or_default()
            }) else {
                continue;
            };
            let method = lines[i..]
                .iter()
                .find_map(|line| line.split("fn ").nth(1))
                .and_then(|rest| rest.split('(').next())
                .unwrap();
            assert!(
                line.ends_with(&format!("{}(guard = \"{}_guard\")]", kind, method)),
                "{} needs its own guard: {}",
                method,
                line
            );
            assert!(
                compact.contains(&format!("candid_guard!({}_guard,\"{}\");", method, method)),
                "the guard of {} has to be defined for this method",
                method
            );
            methods.push((kind, method));
        }
        methods
    }

    fn candid_queries(source: &str) -> Vec<String> {
        candid_methods(source)
            .into_iter()
            .filter(|(kind, _)| kind == &"query")
            .map(|(_, method)| method.to_string())
            .collect()
    }

    #[test]
    fn test_every_candid_method_has_a_guard() {
        let methods: Vec<_> = [
            include_str!("updates.rs"),
            include_str!("queries.rs"),
            include_str!("http.rs"),
            include_str!("dev_helpers.rs"),
        ]
        .iter()
        .flat_map(|source| candid_methods(source))
        .collect();
        assert!(methods.len() > 45);
        // the parser finds the methods
        for method in [
            "add_post",
            "icrc1_transfer",
            "http_request_update",
            "backup",
        ] {
            assert!(methods.contains(&("update", method)), "{}", method);
        }
        for method in ["icrc1_fee", "stable_mem_read", "http_request"] {
            assert!(methods.contains(&("query", method)), "{}", method);
        }
    }

    // The argument of a method with these types, as a client of the canister would encode it.
    fn post_argument(text: &str) -> Vec<u8> {
        candid::encode_args((
            text.to_string(),
            vec![("id".to_string(), Blob::from(vec![1, 2, 3]))],
            Some(7 as PostId),
            None::<RealmId>,
            None::<Blob>,
        ))
        .unwrap()
    }

    #[test]
    fn test_big_numbers() {
        // everything the site and the token clients send
        for method in ["add_post", "icrc1_transfer", "react"] {
            assert!(is_cheap_to_decode(method, &[]));
            assert!(is_cheap_to_decode(method, b"[1,\"text\"]"));
            assert!(is_cheap_to_decode(method, b"DID"));
        }
        assert!(!announces_big_numbers(&candid::encode_args(()).unwrap()));
        assert!(!announces_big_numbers(&post_argument("hello")));
        assert!(!announces_big_numbers(&post_argument(&"DIDL".repeat(1000))));
        assert!(!announces_big_numbers(
            &candid::encode_args((Principal::anonymous(), 1u64, -1i64, 1u8, 0.5f64, true)).unwrap()
        ));
        assert!(!announces_big_numbers(
            &candid::encode_one(serde_bytes::ByteBuf::from(vec![0xff; 100_000])).unwrap()
        ));

        // numbers of arbitrary size, wherever they are
        use candid::{CandidType, Int, Nat};
        #[derive(CandidType)]
        struct Record {
            name: String,
            number: Nat,
        }
        #[derive(CandidType)]
        enum Variant {
            _Text(String),
            Number(Int),
        }
        let nat = || Nat::from(1u8);
        for argument in [
            candid::encode_one(nat()).unwrap(),
            candid::encode_one(Int::from(-1)).unwrap(),
            candid::encode_args(("text", 1u64, nat())).unwrap(),
            candid::encode_one(Some(nat())).unwrap(),
            candid::encode_one(vec![nat()]).unwrap(),
            candid::encode_one(Vec::<Nat>::new()).unwrap(),
            candid::encode_one(None::<Vec<Option<Nat>>>).unwrap(),
            candid::encode_one(Record {
                name: "name".into(),
                number: nat(),
            })
            .unwrap(),
            candid::encode_one(vec![Variant::Number(Int::from(1))]).unwrap(),
            candid::encode_args((post_argument("hello"), 1u8, Some(nat()))).unwrap(),
            // a number of 200 KB
            [b"DIDL\x00\x01\x7d".as_slice(), &[0xff; 200_000], &[0x7f]].concat(),
            // the same type with a longer code
            b"DIDL\x00\x01\xfd\x7f\x01".to_vec(),
            // a function that takes such a number
            b"DIDL\x01\x6a\x01\x7d\x00\x00\x01\x00\x00".to_vec(),
        ] {
            assert!(
                announces_big_numbers(&argument),
                "{:?}",
                &argument[..20.min(argument.len())]
            );
        }

        // broken headers
        for argument in [
            b"DIDL".to_vec(),
            b"DIDL\x00".to_vec(),
            b"DIDL\x00\x01".to_vec(),
            b"DIDL\x01\x6e".to_vec(),
            b"DIDL\x00\x01\x05".to_vec(),
            [b"DIDL".as_slice(), &[0xff; 100]].concat(),
        ] {
            assert!(announces_big_numbers(&argument), "{:?}", argument);
        }

        // the methods of the token standards are the only ones that may get them
        let transfer = candid::encode_one(Record {
            name: "to".into(),
            number: nat(),
        })
        .unwrap();
        assert!(is_cheap_to_decode("icrc1_transfer", &transfer));
        assert!(is_cheap_to_decode("get_transactions", &transfer));
        for method in ["add_post", "http_request_update", "backup", "prod_release"] {
            assert!(!is_cheap_to_decode(method, &transfer));
            assert!(is_cheap_to_decode(method, &post_argument("hello")));
        }
    }

    #[test]
    fn test_type_definitions() {
        // `count` definitions of an optional empty value and one text as the argument
        let message = |count: &[u8], definitions: usize| {
            [
                b"DIDL",
                count,
                &b"\x6e\x7f".repeat(definitions),
                b"\x01\x71\x01x",
            ]
            .concat()
        };
        assert_eq!(type_definitions(&candid::encode_args(()).unwrap()), 0);
        assert_eq!(type_definitions(&post_argument("hello")), 6);

        // the arguments with the most types, with every optional field set
        use crate::env::token::*;
        let account = || Account {
            owner: Principal::anonymous(),
            subaccount: Some(vec![0; 32]),
        };
        let approval = candid::encode_one(ApproveArgs {
            from_subaccount: Some(vec![0; 32]),
            spender: account(),
            amount: 1,
            expected_allowance: Some(1),
            expires_at: Some(1),
            fee: Some(1),
            memo: Some(vec![0; 32]),
            created_at_time: Some(1),
        })
        .unwrap();
        let pull = candid::encode_one(TransferFromArgs {
            spender_subaccount: Some(vec![0; 32]),
            from: account(),
            to: account(),
            amount: 1,
            fee: Some(1),
            memo: Some(vec![0; 32]),
            created_at_time: Some(1),
        })
        .unwrap();
        let consent = candid::encode_one(Icrc21ConsentMessageRequest {
            method: "icrc2_approve".into(),
            arg: approval.clone(),
            user_preferences: Icrc21ConsentMessageSpec {
                metadata: Icrc21ConsentMessageMetadata {
                    language: "en".into(),
                    utc_offset_minutes: Some(60),
                },
                device_spec: Some(Icrc21DeviceSpec::LineDisplay {
                    characters_per_line: 80,
                    lines_per_page: 20,
                }),
            },
        })
        .unwrap();
        for (method, argument) in [
            ("icrc2_approve", approval),
            ("icrc2_transfer_from", pull),
            ("icrc21_canister_call_consent_message", consent),
        ] {
            let definitions = type_definitions(&argument);
            assert!(
                definitions > 0 && definitions <= 8,
                "{}: {}",
                method,
                definitions
            );
            assert!(argument.len() < TOKEN_ARGUMENT_SIZE);
            assert!(is_cheap_to_decode(method, &argument));
        }
        assert_eq!(type_definitions(&message(&[64], 64)), 64);
        assert_eq!(type_definitions(&message(&[0x80, 0x01], 128)), 128);
        assert_eq!(type_definitions(&message(&[0xff, 0x7f], 16_383)), 16_383);
        // longer forms of a number, also of a small one, and messages that end too early
        for argument in [
            message(&[0x80, 0x80, 0x01], 16_384),
            message(&[0xc0, 0x80, 0x00], 64),
            message(
                &[0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00],
                0,
            ),
            b"DIDL".to_vec(),
            b"DIDL\x80".to_vec(),
        ] {
            assert_eq!(type_definitions(&argument), u64::MAX);
        }

        for method in [
            "add_post",
            "http_request_update",
            "icrc1_transfer",
            "icrc1_fee",
        ] {
            assert!(is_cheap_to_decode(method, &message(&[1], 1)));
            assert!(is_cheap_to_decode(method, &message(&[64], 64)));
            // the usual form of 64 and a longer one
            assert!(is_cheap_to_decode(method, &message(&[0xc0, 0x00], 64)));
            for (count, definitions) in [
                (&[65][..], 65),
                (&[0x80, 0x01], 128),
                (&[0xe8, 0x07], 1000),
                (&[0xc0, 0x80, 0x00], 64),
                (&[0x80, 0x80, 0x01], 16_384),
            ] {
                assert!(!is_cheap_to_decode(method, &message(count, definitions)));
            }
        }
    }

    #[test]
    fn test_calls_of_other_canisters() {
        let state = &mut State::default();
        let (user, stranger) = (pr(1), pr(3));
        create_user(state, user);
        let empty = candid::encode_args(()).unwrap();
        let post = post_argument("hello");
        let number = [b"DIDL\x00\x01\x7d".as_slice(), &[0xff; 1000], &[0x7f]].concat();
        let big_number = [b"DIDL\x00\x01\x7d".as_slice(), &[0xff; 3000], &[0x7f]].concat();
        let accepted = |method: &str, caller: Principal, controller: bool, argument: &[u8]| {
            check_call(state, method, caller, controller, argument).is_ok()
        };

        // the token methods are open to everyone, with small arguments
        for method in [
            "icrc1_balance_of",
            "icrc1_fee",
            "icrc2_allowance",
            "icrc3_get_blocks",
            "get_transactions",
            "icrc21_canister_call_consent_message",
        ] {
            for caller in [Principal::anonymous(), stranger, user] {
                assert!(accepted(method, caller, false, &empty), "{}", method);
                assert!(accepted(method, caller, false, &number), "{}", method);
                assert!(!accepted(method, caller, false, &big_number), "{}", method);
            }
        }
        for method in ["icrc1_transfer", "icrc2_approve", "icrc2_transfer_from"] {
            assert!(!accepted(method, Principal::anonymous(), false, &number));
            for caller in [stranger, user] {
                assert!(accepted(method, caller, false, &number), "{}", method);
                assert!(!accepted(method, caller, false, &big_number), "{}", method);
            }
        }

        // everything else never takes such a number, whoever calls
        for method in [
            "add_post",
            "add_post_blob",
            "edit_post",
            "set_avatar",
            "commit_post",
            "link_cold_wallet",
            "http_request_update",
        ] {
            for argument in [&number, &big_number] {
                assert!(!accepted(method, user, false, argument), "{}", method);
                assert!(!accepted(method, user, true, argument), "{}", method);
            }
        }
        assert!(accepted("add_post", user, false, &post));
        assert!(accepted("commit_post", user, false, &empty));
        assert!(!accepted("add_post", stranger, false, &post));
        assert!(!accepted("commit_post", stranger, false, &empty));
        assert!(!accepted("add_post", Principal::anonymous(), false, &post));
        assert!(accepted("http_request_update", stranger, false, &post));
        assert!(accepted("link_cold_wallet", stranger, false, &empty));

        // controllers
        for method in ["backup", "force_emergency_upgrade", "prod_release"] {
            assert!(accepted(method, stranger, true, &empty), "{}", method);
            assert!(!accepted(method, stranger, false, &empty), "{}", method);
            assert!(!accepted(method, user, false, &empty), "{}", method);
            assert!(!accepted(method, stranger, true, &number), "{}", method);
        }

        // queries have to be called as queries
        for method in ["stable_mem_read", "http_request"] {
            assert_eq!(
                check_call(state, method, stranger, true, &empty),
                Err("this method can only be called as a query".to_string())
            );
        }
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
    fn test_queries_with_posts_use_the_filters() {
        let queries = include_str!("queries.rs");
        let mut with_posts = vec![];
        for part in queries.split("\n#[export_name = \"canister_query ").skip(1) {
            let (method, code) = part.split_once('"').unwrap();
            let code = code.split_once("\n}\n").unwrap().0;
            let loads_posts = [
                "Post::get(",
                ".posts(",
                "_posts(state",
                "_posts(realm",
                ".realms_posts(",
                ".last_posts(",
                ".posts_by_tags(",
                ".personal_feed(",
                ".thread(",
            ]
            .iter()
            .any(|call| code.contains(call));
            if !loads_posts {
                continue;
            }
            with_posts.push(method);
            // The stored polls would name everybody who voted anonymously.
            assert!(
                code.contains("reply_posts(") && !code.contains(" reply("),
                "{} has to use reply_posts",
                method
            );
            // Posts of blocked users don't show anywhere but on the page with all proposals.
            assert!(
                method == "proposals"
                    || [
                        "blacklist_filter(",
                        "tab_filter(",
                        ".can_open(",
                        ".personal_feed("
                    ]
                    .iter()
                    .any(|filter| code.contains(filter)),
                "{} doesn't filter blocked users",
                method
            );
        }
        with_posts.sort_unstable();
        assert_eq!(
            with_posts,
            [
                "hot_posts",
                "hot_realm_posts",
                "journal",
                "last_posts",
                "personal_feed",
                "posts",
                "posts_by_tags",
                "proposals",
                "realms_posts",
                "rewarded_posts",
                "thread",
                "user_posts",
                "user_tags"
            ]
        );
    }

    #[test]
    fn test_every_query_is_protected() {
        let queries = include_str!("queries.rs");
        let mut methods = exported_methods(queries, "#[export_name = \"canister_query ");
        assert!(methods.len() > 30);
        let with_macro = [
            candid_queries(queries),
            candid_queries(include_str!("http.rs")),
        ]
        .concat();
        assert_eq!(with_macro, ["stable_mem_read", "http_request"]);
        methods.extend(with_macro);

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
            let with_macro = candid_queries(source);
            for part in source
                .split("\n#[export_name = \"canister_query ")
                .skip(1)
                .chain(
                    with_macro
                        .iter()
                        .map(|method| source.split(&format!("\nfn {}(", method)).nth(1).unwrap()),
                )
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
        let methods = candid_queries(include_str!("updates.rs"));
        assert!(methods.len() > 15);
        for method in methods {
            assert!(
                PUBLIC_METHODS.contains(&method.as_str()),
                "{} has to be public",
                method
            );
            assert!(is_token_method(&method));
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
