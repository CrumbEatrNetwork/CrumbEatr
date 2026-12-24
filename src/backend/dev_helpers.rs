//! Dev methods used for testing only.

use super::*;
use crate::env::post::Post;
use crate::env::user::UserId;
use ic_cdk::spawn;
use ic_cdk_macros::{query, update};
use ic_cdk_timers::set_timer;
use serde_bytes::ByteBuf;
use std::time::Duration;

candid_guard!(reset_guard, "reset");
#[update(guard = "reset_guard")]
async fn reset() {
    clear_buckets().await;
    STATE.with(|cell| cell.replace(Default::default()));
    set_timer(Duration::from_millis(0), || {
        spawn(State::fetch_xdr_rate());
    });
}

candid_guard!(chores_guard, "chores");
#[update(guard = "chores_guard")]
// This method needs to be triggered to test an upgrade locally.
async fn chores() {
    State::chores(time()).await;
}

candid_guard!(weekly_chores_guard, "weekly_chores");
#[update(guard = "weekly_chores_guard")]
async fn weekly_chores() {
    if canisters::check_for_pending_upgrade().is_ok() {
        State::weekly_chores(time()).await;
    } else {
        set_timer(Duration::from_millis(500), || {
            spawn(weekly_chores());
        });
    }
}

candid_guard!(check_guard, "check");
#[query(guard = "check_guard")]
async fn check() {
    let last_id = read(|state| state.next_post_id.saturating_sub(1));
    let ids = (0..=last_id).into_iter().collect::<Vec<_>>();
    let id_chunks = ids.chunks(10000);
    let mut parts: Vec<u64> = Vec::new();
    for chunk in id_chunks {
        let result = async {
            read(|state| {
                chunk
                    .iter()
                    .filter_map(|id| Post::get(&state, &id))
                    .map(|post| post.id)
                    .sum()
            })
        }
        .await;
        parts.push(result);
    }
    let sum: u64 = parts.into_iter().sum();
    assert_eq!(sum, (last_id.pow(2) + last_id) / 2);
}

candid_guard!(clear_buckets_guard, "clear_buckets");
#[update(guard = "clear_buckets_guard")]
async fn clear_buckets() {
    use canisters::management_canister_call;
    for (canister_id, _) in mutate(|state| std::mem::take(&mut state.storage.buckets)) {
        let _: Result<(), _> = management_canister_call(canister_id, "stop_canister").await;
        let _: Result<(), _> = management_canister_call(canister_id, "delete_canister").await;
    }
}

candid_guard!(replace_user_principal_guard, "replace_user_principal");
#[update(guard = "replace_user_principal_guard")]
fn replace_user_principal(principal: String, user_id: UserId) {
    mutate(|state| {
        state
            .principals
            .insert(Principal::from_text(principal).unwrap(), user_id)
    });
}

candid_guard!(create_test_user_guard, "create_test_user");
#[update(guard = "create_test_user_guard")]
fn create_test_user(name: String) -> u64 {
    mutate(|state| {
        state
            .new_test_user(caller(), time(), name.clone(), Some(1_000_000_000))
            .unwrap()
    })
}

candid_guard!(make_arbiter_guard, "make_arbiter");
#[update(guard = "make_arbiter_guard")]
fn make_arbiter(user_handle: String) {
    mutate(|state| {
        state
            .users
            .values_mut()
            .find(|user| &user.name == &user_handle)
            .map(|user| {
                user.arbiter = true;
                user.dev = true;
            })
    });
}

candid_guard!(stable_mem_write_guard, "stable_mem_write");
#[update(guard = "stable_mem_write_guard")]
// Backup restore method.
fn stable_mem_write(input: Vec<(u64, ByteBuf)>) {
    use ic_cdk::api::stable;
    if let Some((page, buffer)) = input.get(0) {
        if buffer.is_empty() {
            return;
        }
        let offset = page * BACKUP_PAGE_SIZE as u64;
        let current_size = stable::stable_size();
        let needed_size = ((offset + buffer.len() as u64) >> 16) + 1;
        let delta = needed_size.saturating_sub(current_size);
        if delta > 0 {
            stable::stable_grow(delta).unwrap_or_else(|_| panic!("couldn't grow memory"));
        }
        stable::stable_write(offset, buffer);
    }
}

candid_guard!(stable_to_heap_guard, "stable_to_heap");
#[update(guard = "stable_to_heap_guard")]
// Backup restore method.
fn stable_to_heap() {
    // A restored backup is kept for inspection even if its token balances can't be rebuilt; the
    // reason is in the logs then.
    let _ = stable_to_heap_core();
}
