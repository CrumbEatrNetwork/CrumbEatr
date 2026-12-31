use crate::env::{post::archive_cold_posts, user::UserFilter};

use super::*;
use env::{
    // canisters::ALPS_CANISTER_ID,  // Used by consolidate_controversial_tokens
    config::CONFIG,
    parse_amount,
    post::{content_size, unique_blobs, Extension, Post, PostId},
    proposals::{Release, Reward},
    storage::Storage,
    // token::{Transaction, TransactionKind},  // Used by consolidate_controversial_tokens
    user::{Draft, User, UserId},
    State,
};
use ic_cdk::{
    api::{
        self,
        call::{arg_data_raw, arg_data_raw_size, reply_raw},
        performance_counter,
    },
    spawn,
};
use ic_cdk_macros::{init, post_upgrade, pre_upgrade, query, update};
use ic_cdk_timers::{set_timer, set_timer_interval};
use ic_ledger_types::{AccountIdentifier, Tokens};
use serde_bytes::ByteBuf;
use std::time::Duration;

#[init]
fn init() {
    mutate(|state| {
        state.load().expect("couldn't load the state");
        state.last_weekly_chores = time();
        state.last_daily_chores = time();
        state.last_hourly_chores = time();
        // Ensure user 0 always has dev status
        if let Some(user) = state.users.get_mut(&0) {
            user.dev = true;
        }
    });
    assets::export_token_supply(env::token::icrc1_total_supply());
    set_timer(Duration::from_millis(0), || {
        spawn(State::fetch_xdr_rate());
    });
    set_timer_interval(Duration::from_secs(15 * 60), || {
        spawn(State::chores(api::time()))
    });
}

#[pre_upgrade]
fn pre_upgrade() {
    mutate(env::memory::heap_to_stable)
}

/// Synchronous post-upgrade fixtures for version-specific migrations
fn sync_post_upgrade_fixtures() {
    // Backfill controlled_realms for all existing realm controllers
    mutate(|state| {
        for (realm_id, realm) in state.realms.iter() {
            for user_id in &realm.controllers {
                if let Some(user) = state.users.get_mut(user_id) {
                    user.controlled_realms.insert(realm_id.clone());
                }
            }
        }
    });

    // Ensure user 0 always has dev status (permanent, cannot be revoked)
    mutate(|state| {
        if let Some(user) = state.users.get_mut(&0) {
            user.dev = true;
        }
    });
}

/// Asynchronous post-upgrade fixtures for version-specific migrations
async fn async_post_upgrade_fixtures() {
    // Future async migrations go here
    // Examples: inter-canister calls, external data fetching, etc.
}

#[post_upgrade]
fn post_upgrade() {
    // 1. Safety check - prevent accidental deployments of dev or staging releases
    #[cfg(any(feature = "dev", feature = "staging"))]
    {
        let ids: &str = include_str!("../../canister_ids.json");
        if ids.contains(&format!("\"ic\": \"{}\"", &api::id().to_string())) {
            panic!("dev or staging feature is enabled!")
        }
    }

    // 2. Memory restoration
    // Without token balances the upgrade doesn't go through, and the previous version keeps
    // running with its own.
    stable_to_heap_core().expect("couldn't load the state");

    // 3. State load (moved before fixtures for safety)
    mutate(|state| state.load()).expect("couldn't load the state");

    // The pages with the token supply are not a part of the saved state.
    assets::export_token_supply(env::token::icrc1_total_supply());

    // 4. Sync fixtures
    sync_post_upgrade_fixtures();

    // 5. Timer setup
    set_timer_interval(Duration::from_secs(15 * 60), || {
        spawn(State::chores(api::time()))
    });
    set_timer(
        Duration::from_millis(0),
        || spawn(State::finalize_upgrade()),
    );

    // 6. Async fixtures
    set_timer(Duration::from_millis(0), || {
        spawn(async_post_upgrade_fixtures())
    });

    // 7. Performance logging
    ic_cdk::println!(
        "Post-upgrade spent {}B instructions",
        performance_counter(0) / 1_000_000_000
    );
}

/*
 * UPDATES
 */

#[cfg(not(feature = "dev"))]
candid_guard!(prod_release_guard, "prod_release");
#[cfg(not(feature = "dev"))]
#[update(guard = "prod_release_guard")]
fn prod_release() -> bool {
    true
}

#[export_name = "canister_update vote_on_poll"]
fn vote_on_poll() {
    let (post_id, vote, anonymously): (PostId, u16, bool) = parse(&arg_data_raw());
    mutate(|state| reply(state.vote_on_poll(caller(), api::time(), post_id, vote, anonymously)));
}

#[export_name = "canister_update report"]
fn report() {
    mutate(|state| {
        let (domain, id, reason): (String, u64, String) = parse(&arg_data_raw());
        reply(state.report(caller(), domain, id, reason))
    });
}

#[export_name = "canister_update vote_on_report"]
fn vote_on_report() {
    mutate(|state| {
        let (domain, id, vote): (String, u64, bool) = parse(&arg_data_raw());
        reply(state.vote_on_report(caller(), domain, id, vote))
    });
    spawn(Storage::erase_images());
}

#[export_name = "canister_update clear_notifications"]
fn clear_notifications() {
    mutate(|state| {
        let ids: Vec<u64> = parse(&arg_data_raw());
        if let Some(user) = state.principal_to_user_mut(caller()) {
            user.clear_notifications(ids)
        }
        reply_raw(&[]);
    })
}

candid_guard!(expect_cold_wallet_guard, "expect_cold_wallet");
#[update(guard = "expect_cold_wallet_guard")]
fn expect_cold_wallet(wallet: Principal) -> Result<(), String> {
    mutate(|state| state.expect_cold_wallet(caller(), wallet))
}

candid_guard!(link_cold_wallet_guard, "link_cold_wallet");
#[update(guard = "link_cold_wallet_guard")]
fn link_cold_wallet(user_id: UserId) -> Result<(), String> {
    mutate(|state| state.link_cold_wallet(caller(), user_id))
}

candid_guard!(unlink_cold_wallet_guard, "unlink_cold_wallet");
#[update(guard = "unlink_cold_wallet_guard")]
fn unlink_cold_wallet() -> Result<(), String> {
    mutate(|state| state.unlink_cold_wallet(caller()))
}

#[export_name = "canister_update withdraw_rewards"]
fn withdraw_rewards() {
    spawn(async {
        reply(State::withdraw_rewards(caller()).await);
    })
}

#[export_name = "canister_update tip"]
fn tip() {
    let (post_id, amount): (PostId, u64) = parse(&arg_data_raw());
    reply(mutate(|state| state.tip(caller(), post_id, amount)));
}

#[export_name = "canister_update react"]
fn react() {
    let (post_id, reaction): (PostId, u16) = parse(&arg_data_raw());
    mutate(|state| reply(state.react(caller(), post_id, reaction, api::time())));
}

#[export_name = "canister_update update_last_activity"]
fn update_last_activity() {
    mutate(|state| {
        if let Some(user) = state.principal_to_user_mut(caller()) {
            user.last_activity = api::time()
        }
    });
    reply_raw(&[]);
}

// migration method from the password login to many iterations login
#[cfg(feature = "dev")]
#[export_name = "canister_update migrate"]
fn migrate() {
    let principal: String = parse(&arg_data_raw());
    reply(mutate(|state| state.migrate(caller(), principal)));
}

#[export_name = "canister_update update_user"]
fn update_user() {
    let (new_name, about, filter, governance, show_posts_in_realms): (
        String,
        String,
        UserFilter,
        bool,
        bool,
    ) = parse(&arg_data_raw());
    reply(User::update(
        caller(),
        optional(new_name),
        about,
        filter,
        governance,
        show_posts_in_realms,
    ))
}

#[export_name = "canister_update update_user_settings"]
fn update_user_settings() {
    let settings: std::collections::BTreeMap<String, String> = parse(&arg_data_raw());
    reply(User::update_settings(caller(), settings))
}

#[export_name = "canister_update create_user"]
fn create_user() {
    let (name, invite, public_key): (String, Option<String>, String) = parse(&arg_data_raw());
    // Local builds and their tests use other logins too.
    if !cfg!(feature = "dev") && !access::uses_internet_identity(caller(), &public_key) {
        return reply(Err::<(), _>(
            "please sign in with Internet Identity to create an account",
        ));
    }
    spawn(async {
        reply(State::create_user(caller(), name, invite).await);
    });
}

#[export_name = "canister_update transfer_credits"]
fn transfer_credits() {
    let (recipient, amount): (UserId, Credits) = parse(&arg_data_raw());
    reply(mutate(|state| {
        let sender = state.principal_to_user(caller()).expect("no user found");
        sender.check_probation(time(), "send credits")?;
        let recipient_name = &state.users.get(&recipient).expect("no user found").name;
        state.credit_transfer(
            sender.id,
            recipient,
            amount,
            CONFIG.credit_transaction_fee,
            Destination::Credits,
            format!(
                "credit transfer from @{} to @{}",
                sender.name, recipient_name
            ),
            Some(format!(
                "You have received `{}` credits from @{}",
                amount, sender.name
            )),
        )
    }))
}

#[export_name = "canister_update widthdraw_rewards"]
fn widthdraw_rewards() {
    spawn(async { reply(State::withdraw_rewards(caller()).await) });
}

#[export_name = "canister_update mint_credits"]
fn mint_credits() {
    spawn(async {
        let kilo_credits: u64 = parse(&arg_data_raw());
        reply(State::mint_credits(caller(), kilo_credits).await)
    });
}

#[export_name = "canister_update create_invite"]
fn create_invite() {
    let credits: Credits = parse(&arg_data_raw());
    spawn(async move { reply(State::create_invite(caller(), credits).await) });
}

#[export_name = "canister_update propose_add_realm_controller"]
fn propose_add_realm_controller() {
    let (description, user_id, realm_id): (String, UserId, RealmId) = parse(&arg_data_raw());
    reply(mutate(|state| {
        proposals::propose(
            state,
            caller(),
            description,
            proposals::Payload::AddRealmController(realm_id, user_id),
            time(),
        )
    }))
}

#[export_name = "canister_update propose_icp_transfer"]
fn propose_icp_transfer() {
    let (description, receiver, amount): (String, String, String) = parse(&arg_data_raw());
    reply({
        match (
            AccountIdentifier::from_hex(&receiver),
            parse_amount(&amount, 8),
        ) {
            (Ok(account), Ok(amount)) => mutate(|state| {
                proposals::propose(
                    state,
                    caller(),
                    description,
                    proposals::Payload::ICPTransfer(account, Tokens::from_e8s(amount)),
                    time(),
                )
            }),
            (Err(err), _) | (_, Err(err)) => Err(err),
        }
    })
}

candid_guard!(propose_release_guard, "propose_release");
#[update(guard = "propose_release_guard")]
fn propose_release(description: String, commit: String, binary: ByteBuf) -> Result<u32, String> {
    mutate(|state| {
        proposals::propose(
            state,
            caller(),
            description,
            proposals::Payload::Release(Release {
                commit,
                binary: binary.to_vec(),
                hash: Default::default(),
            }),
            time(),
        )
    })
}

// ============================================================================
// Dev role management
// ============================================================================

#[export_name = "canister_update nominate_dev"]
fn nominate_dev() {
    let target_user_id: UserId = parse(&arg_data_raw());
    let now = time();
    reply(mutate(|state| {
        state.nominate_dev(caller(), target_user_id, now)
    }))
}

#[export_name = "canister_update vote_on_dev_nomination"]
fn vote_on_dev_nomination() {
    let (target_user_id, approve): (UserId, bool) = parse(&arg_data_raw());
    reply(mutate(|state| {
        state.vote_on_dev_nomination(caller(), target_user_id, approve)
    }))
}

#[export_name = "canister_update revoke_dev"]
fn revoke_dev() {
    let target_user_id: UserId = parse(&arg_data_raw());
    reply(mutate(|state| state.revoke_dev(caller(), target_user_id)))
}

// ============================================================================

#[export_name = "canister_update propose_reward"]
fn propose_reward() {
    let (description, receiver): (String, String) = parse(&arg_data_raw());
    mutate(|state| {
        reply(proposals::propose(
            state,
            caller(),
            description,
            proposals::Payload::Reward(Reward {
                receiver,
                votes: Default::default(),
                minted: 0,
            }),
            time(),
        ))
    })
}

#[export_name = "canister_update propose_funding"]
fn propose_funding() {
    let (description, receiver, tokens): (String, String, u64) = parse(&arg_data_raw());
    mutate(|state| {
        reply(proposals::propose(
            state,
            caller(),
            description,
            proposals::Payload::Fund(receiver, tokens * token::base()),
            time(),
        ))
    })
}

#[export_name = "canister_update vote_on_proposal"]
fn vote_on_proposal() {
    let (proposal_id, vote, data): (u32, bool, String) = parse(&arg_data_raw());
    mutate(|state| {
        reply(proposals::vote_on_proposal(
            state,
            time(),
            caller(),
            proposal_id,
            vote,
            &data,
        ))
    });
    State::install_release_soon();
}

#[export_name = "canister_update cancel_proposal"]
fn cancel_proposal() {
    let proposal_id: u32 = parse(&arg_data_raw());
    mutate(|state| proposals::cancel_proposal(state, caller(), proposal_id));
    reply(());
}

// Has to be called first by every method that accepts a lot of data.
fn count_upload() -> Result<(), String> {
    let bytes = arg_data_raw_size();
    mutate(|state| state.count_upload(caller(), bytes))
}

candid_guard!(add_post_guard, "add_post");
#[update(guard = "add_post_guard")]
/// This method adds a post atomically (from the user's point of view).
async fn add_post(
    body: String,
    blobs: Vec<(String, Blob)>,
    parent: Option<PostId>,
    realm: Option<RealmId>,
    extension: Option<Blob>,
) -> Result<PostId, String> {
    count_upload()?;
    create_post(caller(), body, blobs, parent, realm, extension).await
}

async fn create_post(
    caller: Principal,
    body: String,
    blobs: Vec<(String, Blob)>,
    parent: Option<PostId>,
    realm: Option<RealmId>,
    extension: Option<Blob>,
) -> Result<PostId, String> {
    let blobs = unique_blobs(blobs);
    let size = content_size(&body, &blobs);
    let extension: Option<Extension> = match extension {
        Some(bytes) => {
            Some(serde_json::from_slice(&bytes).map_err(|_| "invalid extension".to_string())?)
        }
        None => None,
    };
    // Proposal posts are only created by `proposals::propose`.
    if matches!(extension, Some(Extension::Proposal(_))) {
        return Err("invalid extension".into());
    }
    let post_id = mutate(|state| {
        // Images are stored in another canister.
        if !blobs.is_empty() {
            state.accepts_new_calls()?;
        }
        let post_id = Post::create(
            state,
            body,
            &blobs,
            caller,
            api::time(),
            parent,
            realm,
            extension,
        )?;
        state.settle_upload(caller, size);
        Ok::<_, String>(post_id)
    })?;
    push::send_collected();
    if !blobs.is_empty() {
        let _call = canisters::open_call(&format!("blobs_storing_for_{}", post_id))?;
        Post::save_blobs(post_id, blobs).await?;
    }
    Ok(post_id)
}

candid_guard!(add_post_data_guard, "add_post_data");
#[update(guard = "add_post_data_guard")]
/// This method initiates an asynchronous post creation.
fn add_post_data(
    body: String,
    realm: Option<RealmId>,
    extension: Option<Blob>,
) -> Result<(), String> {
    count_upload()?;
    mutate(|state| state.create_draft(caller(), body, realm, extension, time()))
}

candid_guard!(add_post_blob_guard, "add_post_blob");
#[update(guard = "add_post_blob_guard")]
/// This method adds a blob to a post being created
fn add_post_blob(id: String, blob: Blob) -> Result<(), String> {
    count_upload()?;
    mutate(|state| state.add_draft_blob(caller(), id, blob))
}

candid_guard!(set_avatar_guard, "set_avatar");
#[update(guard = "set_avatar_guard")]
/// Sets the caller's avatar. `blob` is a center-cropped square JPEG produced by the frontend.
async fn set_avatar(blob: Blob) -> Result<(), String> {
    count_upload()?;
    let result = State::set_avatar(caller(), blob.into_vec()).await;
    spawn(Storage::erase_images());
    result
}

candid_guard!(remove_avatar_guard, "remove_avatar");
#[update(guard = "remove_avatar_guard")]
/// Clears the caller's avatar.
fn remove_avatar() -> Result<(), String> {
    let result = mutate(|state| state.remove_avatar(caller()));
    spawn(Storage::erase_images());
    result
}

candid_guard!(commit_post_guard, "commit_post");
#[update(guard = "commit_post_guard")]
/// This method finalizes the post creation.
async fn commit_post() -> Result<PostId, String> {
    let Draft {
        body,
        realm,
        extension,
        blobs,
        ..
    } = mutate(|state| state.take_draft(caller())).ok_or("no post data found")?;
    create_post(caller(), body, blobs, None, realm, extension).await
}

candid_guard!(edit_post_guard, "edit_post");
#[update(guard = "edit_post_guard")]
async fn edit_post(
    id: PostId,
    body: String,
    blobs: Vec<(String, Blob)>,
    patch: String,
    realm: Option<RealmId>,
) -> Result<(), String> {
    count_upload()?;
    Post::edit(id, body, blobs, patch, realm, caller(), api::time()).await
}

#[export_name = "canister_update delete_post"]
fn delete_post() {
    let bytes = arg_data_raw_size();
    reply(count_upload().and_then(|_| {
        let (post_id, versions): (PostId, Vec<String>) = try_parse(&arg_data_raw())?;
        mutate(|state| {
            state.delete_post(caller(), post_id, versions)?;
            state.settle_upload(caller(), bytes);
            Ok(())
        })
    }));
    spawn(Storage::erase_images());
}

#[export_name = "canister_update toggle_bookmark"]
fn toggle_bookmark() {
    mutate(|state| {
        let post_id: PostId = parse(&arg_data_raw());
        if let Some(user) = state.principal_to_user_mut(caller()) {
            reply(user.toggle_bookmark(post_id));
            return;
        };
        reply(false);
    });
}

#[export_name = "canister_update toggle_following_post"]
fn toggle_following_post() {
    let post_id: PostId = parse(&arg_data_raw());
    let user_id = read(|state| state.principal_to_user(caller()).expect("no user found").id);
    reply(
        mutate(|state| {
            Post::mutate_in_place(state, &post_id, |post| Ok(post.toggle_following(user_id)))
        })
        .unwrap_or_default(),
    )
}

#[export_name = "canister_update toggle_following_user"]
fn toggle_following_user() {
    let followee_id: UserId = parse(&arg_data_raw());
    mutate(|state| reply(state.toggle_following_user(caller(), followee_id)));
    push::send_collected();
}

/// Switches the notifications of one of the caller's devices on or off.
#[export_name = "canister_update push_device"]
fn push_device() {
    let argument = arg_data_raw();
    // Nothing larger is read, whoever calls.
    if argument.len() > access::DEVICE_ARGUMENT_SIZE {
        return reply(Err::<(), String>("invalid device".into()));
    }
    let (hash, on): (String, bool) = parse(&argument);
    let member = caller();
    reply(
        read(|state| state.principal_to_user(member).map(|_| ()))
            .ok_or_else(|| "no user found".to_string())
            .and_then(|_| push::set_device(member, &hash, on, time())),
    )
}

#[export_name = "canister_update toggle_following_feed"]
fn toggle_following_feed() {
    mutate(|state| {
        let tags: Vec<String> = parse(&arg_data_raw());
        reply(
            state
                .principal_to_user_mut(caller())
                .ok_or_else(|| "user not found".to_string())
                .and_then(|user| user.toggle_following_feed(tags)),
        )
    })
}

#[export_name = "canister_update edit_realm"]
fn edit_realm() {
    // Changing a realm is free, so this data always counts as an unpaid upload.
    reply(count_upload().and_then(|_| {
        let (name, realm): (String, Realm) = try_parse(&arg_data_raw())?;
        mutate(|state| state.edit_realm(caller(), name, realm))
    }));
}

#[export_name = "canister_update realm_clean_up"]
fn realm_clean_up() {
    mutate(|state| {
        let (post_id, reason): (PostId, String) = parse(&arg_data_raw());
        reply(state.clean_up_realm(caller(), post_id, reason))
    });
}

#[export_name = "canister_update create_realm"]
fn create_realm() {
    let bytes = arg_data_raw_size();
    reply(count_upload().and_then(|_| {
        let (name, realm): (String, Realm) = try_parse(&arg_data_raw())?;
        mutate(|state| {
            state.create_realm(caller(), name, realm)?;
            state.settle_upload(caller(), bytes);
            Ok(())
        })
    }));
}

#[export_name = "canister_update toggle_realm_membership"]
fn toggle_realm_membership() {
    mutate(|state| {
        let name: String = parse(&arg_data_raw());
        reply(state.toggle_realm_membership(caller(), name))
    })
}

#[export_name = "canister_update toggle_blacklist"]
fn toggle_blacklist() {
    mutate(|state| {
        let user_id: UserId = parse(&arg_data_raw());
        if let Some(user) = state.principal_to_user_mut(caller()) {
            // Prevent self-blocking
            if user_id == user.id {
                return;
            }
            user.toggle_blacklist(user_id);
        }
    });
    reply_raw(&[])
}

#[export_name = "canister_update toggle_filter"]
fn toggle_filter() {
    mutate(|state| {
        let (filter, value): (String, String) = parse(&arg_data_raw());

        // Validate realm exists before allowing filter
        if filter == "realm" && !state.realms.contains_key(&value.to_uppercase()) {
            return reply(Err::<(), String>("realm does not exist".into()));
        }

        reply(if let Some(user) = state.principal_to_user_mut(caller()) {
            user.toggle_filter(filter, value)
        } else {
            Err("no user found".into())
        });
    })
}

candid_guard!(set_emergency_release_guard, "set_emergency_release");
#[update(guard = "set_emergency_release_guard")]
async fn set_emergency_release(binary: ByteBuf) {
    mutate(|state| {
        if binary.is_empty()
            || !state
                .principal_to_user(caller())
                .map(|user| user.arbiter && user.dev)
                .unwrap_or_default()
        {
            return;
        }
        state.set_emergency_release(binary.into_vec(), time());
    });
}

#[export_name = "canister_update confirm_emergency_release"]
fn confirm_emergency_release() {
    mutate(|state| {
        let principal = caller();
        if let Some(user) = state.principal_to_user(principal) {
            let user_balance = user.balance;
            let user_cold_balance = user.cold_balance;
            let user_cold_wallet = user.cold_wallet;
            let hash: String = parse(&arg_data_raw());
            use sha2::{Digest, Sha256};
            let mut hasher = Sha256::new();
            hasher.update(&state.emergency_binary);
            if hash == format!("{:x}", hasher.finalize()) {
                state.emergency_votes.insert(principal, user_balance);
                if let Some(principal) = user_cold_wallet {
                    state.emergency_votes.insert(principal, user_cold_balance);
                }
            }
        }
        reply_raw(&[]);
    });
    State::install_release_soon();
}

// This function is the last resort of triggering the emergency upgrade and is expected to be used.
candid_guard!(force_emergency_upgrade_guard, "force_emergency_upgrade");
#[update(guard = "force_emergency_upgrade_guard")]
fn force_emergency_upgrade() -> bool {
    let caller = ic_cdk::caller();
    if !ic_cdk::api::is_controller(&caller) {
        ic_cdk::trap("only controllers can force emergency upgrades");
    }
    mutate(|state| state.execute_pending_emergency_upgrade(true))
}

fn caller() -> Principal {
    let caller = ic_cdk::caller();
    assert_ne!(caller, Principal::anonymous(), "authentication required");
    caller
}

// ICRC method implementations
use env::token::{
    Account, Allowance, AllowanceArgs, ApproveArgs, ApproveError, Icrc21ConsentMessageRequest,
    Icrc21ConsentMessageResponse, Standard, TransferArgs, TransferError, TransferFromArgs,
    TransferFromError, Value,
};

candid_guard!(icrc1_balance_of_guard, "icrc1_balance_of");
#[query(guard = "icrc1_balance_of_guard")]
fn icrc1_balance_of(account: Account) -> u128 {
    env::token::icrc1_balance_of(account)
}

candid_guard!(icrc1_decimals_guard, "icrc1_decimals");
#[query(guard = "icrc1_decimals_guard")]
fn icrc1_decimals() -> u8 {
    env::token::icrc1_decimals()
}

candid_guard!(icrc1_fee_guard, "icrc1_fee");
#[query(guard = "icrc1_fee_guard")]
fn icrc1_fee() -> u128 {
    env::token::icrc1_fee()
}

candid_guard!(icrc1_metadata_guard, "icrc1_metadata");
#[query(guard = "icrc1_metadata_guard")]
fn icrc1_metadata() -> Vec<(String, Value)> {
    env::token::icrc1_metadata()
}

candid_guard!(icrc1_minting_account_guard, "icrc1_minting_account");
#[query(guard = "icrc1_minting_account_guard")]
fn icrc1_minting_account() -> Option<Account> {
    env::token::icrc1_minting_account()
}

candid_guard!(icrc1_name_guard, "icrc1_name");
#[query(guard = "icrc1_name_guard")]
fn icrc1_name() -> String {
    env::token::icrc1_name()
}

candid_guard!(icrc1_supported_standards_guard, "icrc1_supported_standards");
#[query(guard = "icrc1_supported_standards_guard")]
fn icrc1_supported_standards() -> Vec<Standard> {
    env::token::icrc1_supported_standards()
}

candid_guard!(
    icrc10_supported_standards_guard,
    "icrc10_supported_standards"
);
#[query(guard = "icrc10_supported_standards_guard")]
fn icrc10_supported_standards() -> Vec<Standard> {
    env::token::icrc1_supported_standards()
}

candid_guard!(icrc1_symbol_guard, "icrc1_symbol");
#[query(guard = "icrc1_symbol_guard")]
fn icrc1_symbol() -> String {
    env::token::icrc1_symbol()
}

candid_guard!(icrc1_total_supply_guard, "icrc1_total_supply");
#[query(guard = "icrc1_total_supply_guard")]
fn icrc1_total_supply() -> u128 {
    env::token::icrc1_total_supply()
}

candid_guard!(icrc1_transfer_guard, "icrc1_transfer");
#[update(guard = "icrc1_transfer_guard")]
fn icrc1_transfer(args: TransferArgs) -> Result<u128, TransferError> {
    env::token::icrc1_transfer(args)
}

candid_guard!(icrc2_allowance_guard, "icrc2_allowance");
#[query(guard = "icrc2_allowance_guard")]
fn icrc2_allowance(args: AllowanceArgs) -> Allowance {
    env::token::icrc2_allowance(args)
}

candid_guard!(icrc2_approve_guard, "icrc2_approve");
#[update(guard = "icrc2_approve_guard")]
fn icrc2_approve(args: ApproveArgs) -> Result<u128, ApproveError> {
    env::token::icrc2_approve(args)
}

candid_guard!(icrc2_transfer_from_guard, "icrc2_transfer_from");
#[update(guard = "icrc2_transfer_from_guard")]
fn icrc2_transfer_from(args: TransferFromArgs) -> Result<u128, TransferFromError> {
    env::token::icrc2_transfer_from(args)
}

candid_guard!(
    icrc21_canister_call_consent_message_guard,
    "icrc21_canister_call_consent_message"
);
#[update(guard = "icrc21_canister_call_consent_message_guard")]
fn icrc21_canister_call_consent_message(
    request: Icrc21ConsentMessageRequest,
) -> Icrc21ConsentMessageResponse {
    env::token::icrc21_canister_call_consent_message(request)
}

// ICRC-3 Methods
use env::token::{
    BlockType, DataCertificate, GetArchivesRequest, GetArchivesResult, GetBlocksRequest,
    GetBlocksResponse, GetTransactionsRequest, GetTransactionsResponse,
};

candid_guard!(get_transactions_guard, "get_transactions");
#[query(guard = "get_transactions_guard")]
fn get_transactions(req: GetTransactionsRequest) -> GetTransactionsResponse {
    env::token::get_transactions(req)
}

candid_guard!(icrc3_get_transactions_guard, "icrc3_get_transactions");
#[query(guard = "icrc3_get_transactions_guard")]
fn icrc3_get_transactions(req: GetTransactionsRequest) -> GetTransactionsResponse {
    env::token::get_transactions(req)
}

candid_guard!(icrc3_get_blocks_guard, "icrc3_get_blocks");
#[query(guard = "icrc3_get_blocks_guard")]
fn icrc3_get_blocks(req: Vec<GetBlocksRequest>) -> GetBlocksResponse {
    env::token::icrc3_get_blocks(req)
}

candid_guard!(icrc3_get_archives_guard, "icrc3_get_archives");
#[query(guard = "icrc3_get_archives_guard")]
fn icrc3_get_archives(req: GetArchivesRequest) -> Vec<GetArchivesResult> {
    env::token::icrc3_get_archives(req)
}

candid_guard!(icrc3_get_tip_certificate_guard, "icrc3_get_tip_certificate");
#[query(guard = "icrc3_get_tip_certificate_guard")]
fn icrc3_get_tip_certificate() -> Option<DataCertificate> {
    env::token::icrc3_get_tip_certificate()
}

candid_guard!(
    icrc3_supported_block_types_guard,
    "icrc3_supported_block_types"
);
#[query(guard = "icrc3_supported_block_types_guard")]
fn icrc3_supported_block_types() -> Vec<BlockType> {
    env::token::icrc3_supported_block_types()
}

#[test]
fn check_candid_interface_compatibility() {
    use candid_parser::utils::{service_equal, CandidSource};

    fn source_to_str(source: &CandidSource) -> String {
        match source {
            CandidSource::File(f) => std::fs::read_to_string(f).unwrap_or_else(|_| "".to_string()),
            CandidSource::Text(t) => t.to_string(),
        }
    }

    fn check_service_equal(new_name: &str, new: CandidSource, old_name: &str, old: CandidSource) {
        let new_str = source_to_str(&new);
        let old_str = source_to_str(&old);
        match service_equal(new, old) {
            Ok(_) => {}
            Err(e) => {
                eprintln!(
                    "{} is not compatible with {}!\n\n\
            {}:\n\
            {}\n\n\
            {}:\n\
            {}\n",
                    new_name, old_name, new_name, new_str, old_name, old_str
                );
                panic!("{:?}", e);
            }
        }
    }

    use crate::http::{HttpRequest, HttpResponse};
    use crate::token::{Account, Standard, TransferArgs, TransferError, Value};
    candid::export_service!();

    let new_interface = __export_service();

    // check the public interface against the actual one
    let old_interface = std::path::PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap())
        .join("crumbeatr.did");

    check_service_equal(
        "actual ledger candid interface",
        candid_parser::utils::CandidSource::Text(&new_interface),
        "declared candid interface in crumbeatr.did file",
        candid_parser::utils::CandidSource::File(old_interface.as_path()),
    );
}

candid_guard!(backup_guard, "backup");
#[update(guard = "backup_guard")]
fn backup() {
    let caller = ic_cdk::caller();
    if !ic_cdk::api::is_controller(&caller) {
        ic_cdk::trap("only controllers can call backup");
    }
    mutate(|state| {
        if !state.backup_exists {
            env::memory::heap_to_stable(state);
            state.backup_exists = true;
        }
    })
}

#[export_name = "canister_update archive"]
fn archive() {
    mutate(|state| {
        let user = state.principal_to_user(caller()).unwrap();
        if !user.arbiter || state.last_archive + MINUTE * 15 > time() {
            return;
        }
        state
            .logger
            .debug(format!("@{} triggered archiving.", user.name));
        let n: usize = parse(&arg_data_raw());
        if let Err(err) = archive_cold_posts(state, n) {
            state
                .logger
                .error(format!("couldn't archive cold data: {:?}", err));
        } else {
            state.last_archive = time();
        }
    });
    reply_raw(&[]);
}

// /// Consolidates tokens from controversial users to ALPS.
// /// Fee (0.25 CRUMB) is burned, remainder sent to ALPS, account ends at 0.
// /// If balance <= fee, nothing can be sent (would be 0 or negative).
// /// Returns list of (user_id, username, amount_sent_to_alps).
// #[update]
// fn consolidate_controversial_tokens() -> Result<Vec<(UserId, String, u64)>, String> {
//     if !ic_cdk::api::is_controller(&caller()) {
//         return Err("unauthorized: controller only".into());
//     }
//
//     let alps_principal =
//         Principal::from_text(ALPS_CANISTER_ID).map_err(|_| "invalid ALPS canister ID")?;
//     let alps_account = Account {
//         owner: alps_principal,
//         subaccount: None,
//     };
//
//     let fee = CONFIG.transaction_fee; // 25 = 0.25 CRUMB
//     let now = time();
//
//     mutate(|state| {
//         let mut consolidated: Vec<(UserId, String, u64)> = Vec::new();
//
//         // Collect controversial users with their principal and cold wallet
//         let users_to_process: Vec<(UserId, String, Principal, Option<Principal>)> = state
//             .users
//             .values()
//             .filter(|user| user.controversial())
//             .map(|user| (user.id, user.name.clone(), user.principal, user.cold_wallet))
//             .collect();
//
//         for (user_id, username, principal, cold_wallet) in users_to_process {
//             let mut total_to_alps = 0u64;
//
//             // Consolidate from main account
//             let user_account = Account {
//                 owner: principal,
//                 subaccount: None,
//             };
//             let balance = state.balances.get(&user_account).copied().unwrap_or(0);
//             if balance > fee {
//                 let amount_to_alps = balance - fee;
//                 // Balance goes to 0: amount sent to ALPS, fee burned
//                 state.balances.remove(&user_account);
//
//                 let alps_balance = state.balances.get(&alps_account).copied().unwrap_or(0);
//                 state
//                     .balances
//                     .insert(alps_account.clone(), alps_balance + amount_to_alps);
//
//                 state.ledger.push(Transaction {
//                     timestamp: now,
//                     from: user_account,
//                     to: alps_account.clone(),
//                     amount: amount_to_alps,
//                     fee,
//                     memo: None,
//                     kind: Some(TransactionKind::TransferFrom),
//                 });
//
//                 total_to_alps += amount_to_alps;
//             }
//
//             // Consolidate from cold wallet if present
//             if let Some(cold_principal) = cold_wallet {
//                 let cold_account = Account {
//                     owner: cold_principal,
//                     subaccount: None,
//                 };
//                 let cold_balance = state.balances.get(&cold_account).copied().unwrap_or(0);
//                 if cold_balance > fee {
//                     let amount_to_alps = cold_balance - fee;
//                     // Balance goes to 0: amount sent to ALPS, fee burned
//                     state.balances.remove(&cold_account);
//
//                     let alps_balance = state.balances.get(&alps_account).copied().unwrap_or(0);
//                     state
//                         .balances
//                         .insert(alps_account.clone(), alps_balance + amount_to_alps);
//
//                     state.ledger.push(Transaction {
//                         timestamp: now,
//                         from: cold_account,
//                         to: alps_account.clone(),
//                         amount: amount_to_alps,
//                         fee,
//                         memo: None,
//                         kind: Some(TransactionKind::TransferFrom),
//                     });
//
//                     total_to_alps += amount_to_alps;
//                 }
//             }
//
//             // Update user struct balances
//             if total_to_alps > 0 {
//                 if let Some(user) = state.users.get_mut(&user_id) {
//                     user.balance = 0;
//                     user.cold_balance = 0;
//                 }
//                 consolidated.push((user_id, username, total_to_alps));
//             }
//         }
//
//         let total: u64 = consolidated.iter().map(|(_, _, amt)| amt).sum();
//         state.logger.info(format!(
//             "Consolidated {} CRUMB from {} controversial users to ALPS",
//             total as f64 / 100.0,
//             consolidated.len()
//         ));
//
//         Ok(consolidated)
//     })
// }
