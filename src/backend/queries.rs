use std::cmp::Reverse;
use std::collections::BTreeMap;

use crate::env::{token::Token, token::TransactionKind, user::UserFilter};

use super::*;
use access::query_only;
use candid::Principal;
use env::{
    config::CONFIG,
    memory,
    post::{Post, PostId},
    user::UserId,
    State,
};
use ic_cdk::{
    api::{self, call::arg_data_raw},
    caller,
};
use ic_cdk_macros::query;
use serde_bytes::ByteBuf;

#[export_name = "canister_query check_invite"]
fn check_invite() {
    query_only();
    let code: String = parse(&arg_data_raw());
    read(|state| reply(state.valid_invite(&code, time())))
}

#[export_name = "canister_query donors"]
fn donors() {
    query_only();
    read(|state| {
        let boostraping_mode =
            state.balances.values().sum::<Token>() < CONFIG.boostrapping_threshold_tokens;
        let mut donors = state
            .users
            .values()
            .map(|user| {
                (
                    user.id,
                    user.mintable_tokens(state, 1, boostraping_mode)
                        .map(|(_, tokens)| tokens)
                        .sum::<Token>(),
                )
            })
            .collect::<Vec<_>>();

        donors.sort_unstable_by_key(move |(_, tokens)| Reverse(*tokens));
        donors.truncate(100);

        reply(donors);
    });
}

#[export_name = "canister_query distribution"]
fn distribution() {
    query_only();
    read(|state| {
        reply(&state.distribution_reports);
    });
}

#[export_name = "canister_query balances"]
fn balances() {
    query_only();
    read(|state| {
        reply(
            state
                .balances
                .iter()
                .map(|(acc, balance)| {
                    (
                        acc,
                        balance,
                        state
                            .principal_to_user_or_cold_wallet(acc.owner)
                            .or(state.user(&acc.owner.to_string()))
                            .map(|u| u.id),
                    )
                })
                .collect::<Vec<_>>(),
        );
    });
}

#[export_name = "canister_query tokens_to_mint"]
fn tokens_to_mint() {
    query_only();
    read(|state| reply(state.tokens_to_mint().into_iter().collect::<Vec<_>>()))
}

#[export_name = "canister_query transaction"]
fn transaction() {
    query_only();
    let id: usize = parse(&arg_data_raw());
    read(|state| reply(state.ledger.get(id).ok_or("not found")));
}

#[export_name = "canister_query transactions"]
fn transactions() {
    query_only();
    let (page, principal, subaccount): (usize, String, String) = parse(&arg_data_raw());
    read(|state| {
        let iter = state.ledger.iter().enumerate();
        let owner = Principal::from_text(principal).expect("invalid principal");
        let subaccount = hex::decode(subaccount).expect("invalid subaccount");
        let iter: Box<dyn DoubleEndedIterator<Item = _>> = if Principal::anonymous() == owner {
            Box::new(iter.filter(|(_, t)| {
                // Filter out Approve and Burn transactions from UI
                match &t.kind {
                    Some(TransactionKind::Approve) => false,
                    Some(TransactionKind::Burn) => false,
                    _ => true, // Include Transfer, Mint, TransferFrom, and legacy transactions (None)
                }
            }))
        } else {
            Box::new(iter.filter(|(_, t)| {
                // Filter by account ownership
                let matches_account = t.to.owner == owner
                    && (t.to.subaccount.is_none() || t.to.subaccount.as_ref() == Some(&subaccount))
                    || t.from.owner == owner
                        && (t.from.subaccount.is_none()
                            || t.from.subaccount.as_ref() == Some(&subaccount));

                // Filter out Approve and Burn transactions from UI
                let is_displayable = match &t.kind {
                    Some(TransactionKind::Approve) => false,
                    Some(TransactionKind::Burn) => false,
                    _ => true, // Include Transfer, Mint, TransferFrom, and legacy transactions (None)
                };

                matches_account && is_displayable
            }))
        };
        reply(
            iter.rev()
                .skip(page * CONFIG.feed_page_size)
                .take(CONFIG.feed_page_size)
                .collect::<Vec<(usize, _)>>(),
        );
    });
}

#[export_name = "canister_query proposal"]
fn proposal() {
    query_only();
    read(|state| {
        let id: u32 = parse(&arg_data_raw());
        reply(
            state
                .proposals
                .iter()
                .find(|proposal| proposal.id == id)
                .ok_or("no proposal found"),
        )
    })
}

#[export_name = "canister_query proposals"]
fn proposals() {
    query_only();
    let page_size = 10;
    let page: usize = parse(&arg_data_raw());
    read(|state| {
        reply_posts(
            state,
            state
                .proposals
                .iter()
                .rev()
                .skip(page * page_size)
                .take(page_size)
                .filter_map(|proposal| Post::get(state, &proposal.post_id)),
        )
    })
}

fn sorted_realms(
    state: &State,
    order: String,
) -> Box<dyn Iterator<Item = (&'_ String, &'_ Realm)> + '_> {
    let realm_vp = read(|state| {
        state
            .users
            .values()
            .fold(BTreeMap::default(), |mut acc, user| {
                let vp = (user.total_balance() as f32).sqrt() as u64;
                user.realms.iter().for_each(|realm_id| {
                    acc.entry(realm_id.clone())
                        .and_modify(|realm_vp| *realm_vp += vp)
                        .or_insert(vp);
                });
                acc
            })
    });
    let mut realms = state.realms.iter().collect::<Vec<_>>();
    if order != "name" {
        realms.sort_unstable_by_key(|(realm_id, realm)| match order.as_str() {
            "popularity" => {
                let realm_vp = realm_vp.get(realm_id.as_str()).copied().unwrap_or(1);
                let vp = if realm.whitelist.is_empty() {
                    realm_vp
                } else {
                    1
                };
                let moderation = if realm.filter == UserFilter::default() {
                    1
                } else {
                    realm_vp
                };
                Reverse(
                    vp * moderation
                        + (realm.num_members as f32).sqrt() as u64
                        + (realm.posts.len() as f32).sqrt() as u64,
                )
            }
            _ => Reverse(realm.last_update),
        });
    }
    Box::new(realms.into_iter())
}

#[export_name = "canister_query realms_data"]
fn realms_data() {
    query_only();
    read(|state| {
        let user_id = state.principal_to_user(caller()).map(|user| user.id);
        reply(
            state
                .realms
                .iter()
                .filter(|(_, realm)| realm.last_update + 2 * WEEK > time())
                .map(|(name, realm)| {
                    (
                        name,
                        (
                            &realm.label_color,
                            user_id.map(|id| realm.controllers.contains(&id)),
                            &realm.filter,
                        ),
                    )
                })
                .collect::<BTreeMap<_, _>>(),
        );
    });
}

#[export_name = "canister_query realms"]
fn realms() {
    query_only();
    let realm_ids: Vec<String> = parse(&arg_data_raw());
    mutate(|state| {
        reply(
            realm_ids
                .into_iter()
                .filter_map(|realm_id| {
                    state.realms.remove(&realm_id).map(|mut realm| {
                        realm.num_posts = realm.posts.len();
                        realm.posts.clear();
                        realm
                    })
                })
                .collect::<Vec<_>>(),
        )
    })
}

#[export_name = "canister_query all_realms"]
fn all_realms() {
    query_only();
    let page_size = 20;
    read(|state| {
        let (order, page): (String, usize) = parse(&arg_data_raw());
        reply(
            sorted_realms(state, order)
                .skip(page * page_size)
                .take(page_size)
                .collect::<Vec<_>>(),
        );
    })
}

#[export_name = "canister_query user_posts"]
fn user_posts() {
    query_only();
    let (handle, page, offset): (String, usize, PostId) = parse(&arg_data_raw());
    read(|state| {
        let caller_user = state.principal_to_user(caller());
        resolve_handle(state, Some(&handle)).map(|target_user| {
            let judging = caller_user.is_some_and(|user| user.judges(target_user));
            reply_posts(
                state,
                target_user
                    .posts(state, offset, true)
                    .filter(|post| judging || blacklist_filter(caller_user, post))
                    .skip(CONFIG.feed_page_size * page)
                    .take(CONFIG.feed_page_size),
            )
        })
    });
}

#[export_name = "canister_query rewarded_posts"]
fn rewarded_posts() {
    query_only();
    let (handle, page, offset): (String, usize, PostId) = parse(&arg_data_raw());
    read(|state| {
        let caller_user = state.principal_to_user(caller());
        resolve_handle(state, Some(&handle)).map(|target_user| {
            reply_posts(
                state,
                target_user
                    .posts(state, offset, true)
                    .filter(|post| !post.reactions.is_empty())
                    .filter(|post| blacklist_filter(caller_user, post))
                    .skip(CONFIG.feed_page_size * page)
                    .take(CONFIG.feed_page_size),
            )
        })
    });
}

#[export_name = "canister_query user_tags"]
fn user_tags() {
    query_only();
    let (handle, page, offset): (String, usize, PostId) = parse(&arg_data_raw());
    let tag = format!("@{}", handle);
    read(|state| {
        let user = state.principal_to_user(caller());
        reply_posts(
            state,
            state
                .last_posts(None, offset, 0, true)
                .filter(|post| post.body.contains(&tag))
                .filter(|post| blacklist_filter(user, post))
                .skip(CONFIG.feed_page_size * page)
                .take(CONFIG.feed_page_size),
        )
    });
}

#[export_name = "canister_query user"]
fn user() {
    query_only();
    let input: Vec<String> = parse(&arg_data_raw());
    let own_profile_fetch = input.is_empty();
    mutate(|state| {
        let viewer = state.principal_to_user(caller()).map(|user| user.id);
        let handle = input.into_iter().next();
        let user_id = match resolve_handle(state, handle.as_ref()) {
            Some(value) => value.id,
            _ => return reply(None as Option<User>),
        };
        let user = state.users.get_mut(&user_id).expect("user not found");
        user.num_posts = user.posts.len();
        user.posts.clear();
        if own_profile_fetch {
            user.accounting.clear();
        } else {
            user.bookmarks.clear();
            user.notifications.clear();
        }
        // Whom and what a user blocked or muted is nobody else's business. The viewer only gets to
        // know if they are blocked themselves.
        if viewer != Some(user_id) {
            user.blacklist.retain(|id| Some(*id) == viewer);
            user.filters.users.clear();
            user.filters.tags.clear();
            user.filters.realms.clear();
        }
        reply(user);
    });
}

#[export_name = "canister_query tags_cost"]
fn tags_cost() {
    query_only();
    let tags: Vec<String> = parse(&arg_data_raw());
    read(|state| reply(state.tags_cost(Box::new(tags.iter()))))
}

#[export_name = "canister_query invites"]
fn invites() {
    query_only();
    read(|state| reply(state.invites(caller())));
}

#[export_name = "canister_query posts"]
fn posts() {
    query_only();
    let ids: Vec<PostId> = parse(&arg_data_raw());
    read(|state| {
        let user = state.principal_to_user(caller());
        reply_posts(
            state,
            ids.into_iter()
                .filter_map(|id| Post::get(state, &id))
                .filter(|post| user.is_none_or(|user| user.can_open(state, post))),
        );
    })
}

#[export_name = "canister_query journal"]
fn journal() {
    query_only();
    let (handle, page, offset): (String, usize, PostId) = parse(&arg_data_raw());
    read(|state| {
        let caller_user = state.principal_to_user(caller());
        reply_posts(
            state,
            state.user(&handle).into_iter().flat_map(|target_user| {
                target_user
                    .posts(state, offset, false)
                    .filter(|post| !post.is_deleted() && !post.body.starts_with('@'))
                    .filter(|post| blacklist_filter(caller_user, post))
                    .skip(page * CONFIG.feed_page_size)
                    .take(CONFIG.feed_page_size)
            }),
        );
    })
}

/// Returns the posts to the caller. All queries with posts have to use it, see `Post::for_viewer`.
fn reply_posts<'a>(state: &State, posts: impl Iterator<Item = &'a Post>) {
    let viewer = state.principal_to_user(caller()).map(|user| user.id);
    reply(
        posts
            .map(|post| post.for_viewer(viewer))
            .collect::<Vec<_>>(),
    );
}

/// Returns the test for the posts in the tabs of the home page or of a realm, see `User::tab_filter`.
/// Visitors see everything.
fn tab_filter<'a>(
    state: &'a State,
    realm: Option<&RealmId>,
    user: Option<&'a User>,
) -> impl Fn(&Post) -> bool + 'a {
    let wanted = user.map(|user| user.tab_filter(state, realm));
    move |post: &Post| wanted.as_ref().is_none_or(|wanted| wanted(post))
}

/// For everything that isn't a tab: people see what they open themselves, only blocked users stay out.
/// Takes user as parameter to avoid repeated caller() lookups per post.
fn blacklist_filter(user: Option<&User>, post: &Post) -> bool {
    user.map(|u| !u.blacklist.contains(&post.user))
        .unwrap_or(true)
}

// In all feeds, the page is cut last: a post that is left out afterwards would make it shorter, and a
// short page means that the feed has ended.

#[export_name = "canister_query hot_realm_posts"]
fn hot_realm_posts() {
    query_only();
    // The last argument is the offset of older versions of the page.
    let (realm, page, _): (String, usize, PostId) = parse(&arg_data_raw());
    let realm = optional(realm);
    read(|state| {
        let wanted = tab_filter(state, realm.as_ref(), state.principal_to_user(caller()));
        reply_posts(
            state,
            state
                .hot_posts(realm, time(), move |post| {
                    post.realm.is_some() && wanted(post)
                })
                .skip(page * CONFIG.feed_page_size)
                .take(CONFIG.feed_page_size),
        )
    });
}

#[export_name = "canister_query hot_posts"]
fn hot_posts() {
    query_only();
    // The last argument is the offset of older versions of the page.
    let (realm, page, _): (String, usize, PostId) = parse(&arg_data_raw());
    let realm = optional(realm);
    read(|state| {
        let wanted = tab_filter(state, realm.as_ref(), state.principal_to_user(caller()));
        reply_posts(
            state,
            state
                .hot_posts(realm, time(), wanted)
                .skip(page * CONFIG.feed_page_size)
                .take(CONFIG.feed_page_size),
        )
    });
}

#[export_name = "canister_query realms_posts"]
fn realms_posts() {
    query_only();
    let (page, offset): (usize, PostId) = parse(&arg_data_raw());
    read(|state| {
        let wanted = tab_filter(state, None, state.principal_to_user(caller()));
        reply_posts(
            state,
            state
                .realms_posts(caller(), offset)
                .filter(|post| wanted(post))
                .skip(page * CONFIG.feed_page_size)
                .take(CONFIG.feed_page_size),
        )
    });
}

#[export_name = "canister_query last_posts"]
fn last_posts() {
    query_only();
    let (realm, page, offset, filtered): (String, usize, PostId, bool) = parse(&arg_data_raw());
    let realm = optional(realm);
    read(|state| {
        let user = state.principal_to_user(caller());
        let wanted = tab_filter(state, realm.as_ref(), user);
        // Without a realm and a filter, this is the page with all new posts and not a tab.
        let tab = filtered || realm.is_some();
        reply_posts(
            state,
            state
                .last_posts(realm, offset, 0, /* with_comments = */ false)
                .filter(|post| {
                    if tab {
                        wanted(post)
                    } else {
                        blacklist_filter(user, post)
                    }
                })
                .skip(page * CONFIG.feed_page_size)
                .take(CONFIG.feed_page_size),
        )
    });
}

#[export_name = "canister_query posts_by_tags"]
fn posts_by_tags() {
    query_only();
    let (realm, tags, users, page, offset): (String, Vec<String>, Vec<UserId>, usize, PostId) =
        parse(&arg_data_raw());
    read(|state| {
        let user = state.principal_to_user(caller());
        reply_posts(
            state,
            state
                .posts_by_tags(optional(realm), tags, users, offset)
                .filter(|post| blacklist_filter(user, post))
                .skip(page * CONFIG.feed_page_size)
                .take(CONFIG.feed_page_size),
        )
    });
}

#[export_name = "canister_query personal_feed"]
fn personal_feed() {
    query_only();
    let (page, offset): (usize, PostId) = parse(&arg_data_raw());
    read(|state| {
        reply_posts(
            state,
            state
                .principal_to_user(caller())
                .into_iter()
                .flat_map(|user| user.personal_feed(state, page, offset)),
        )
    });
}

#[export_name = "canister_query thread"]
fn thread() {
    query_only();
    let id: PostId = parse(&arg_data_raw());
    read(|state| {
        let user = state.principal_to_user(caller());
        reply_posts(
            state,
            state
                .thread(id)
                .filter_map(|id| Post::get(state, &id))
                .filter(|post| user.is_none_or(|user| user.can_open(state, post))),
        )
    })
}

#[export_name = "canister_query validate_username"]
fn validate_username() {
    query_only();
    let name: String = parse(&arg_data_raw());
    read(|state| reply(state.validate_username(&name)));
}

#[export_name = "canister_query recent_tags"]
fn recent_tags() {
    query_only();
    let (realm, n): (String, u64) = parse(&arg_data_raw());
    read(|state| reply(state.recent_tags(optional(realm), n)));
}

#[export_name = "canister_query users"]
fn users() {
    query_only();
    read(|state| {
        reply(
            state
                .users
                .values()
                .map(|user| (user.id, user.name.clone(), user.rewards()))
                .collect::<Vec<(UserId, String, i64)>>(),
        )
    });
}

#[export_name = "canister_query get_dev_nomination"]
fn get_dev_nomination() {
    query_only();
    let user_id: UserId = parse(&arg_data_raw());
    read(|state| reply(state.dev_nominations.get(&user_id)))
}

#[export_name = "canister_query config"]
fn config() {
    query_only();
    reply(CONFIG);
}

#[export_name = "canister_query logs"]
fn logs() {
    query_only();
    read(|state| reply(state.logs().collect::<Vec<_>>()));
}

#[export_name = "canister_query recovery_state"]
fn recovery_state() {
    query_only();
    read(|state| reply(state.recovery_state()));
}

#[export_name = "canister_query stats"]
fn stats() {
    query_only();
    read(|state| {
        // Ensure stats are safe to call even during initialization
        let current_time = api::time();
        reply(state.stats(current_time))
    });
}

#[export_name = "canister_query search"]
fn search() {
    query_only();
    let query: String = parse(&arg_data_raw());
    read(|state| {
        let results = env::search::search(state, query);
        let blacklist = state.principal_to_user(caller()).map(|u| &u.blacklist);
        reply(
            results
                .into_iter()
                .filter(|r| {
                    // Only filter post results; let user/realm results through
                    r.result != "post"
                        || blacklist.map(|bl| !bl.contains(&r.user_id)).unwrap_or(true)
                })
                .collect::<Vec<_>>(),
        )
    });
}

#[export_name = "canister_query realm_search"]
fn realm_search() {
    query_only();
    let query: String = parse(&arg_data_raw());
    read(|state| reply(env::search::realm_search(state, query)));
}

candid_guard!(stable_mem_read_guard, "stable_mem_read");
#[query(guard = "stable_mem_read_guard")]
fn stable_mem_read(page: u64) -> Vec<(u64, Blob)> {
    query_only();
    let caller = ic_cdk::caller();
    if !ic_cdk::api::is_controller(&caller) {
        ic_cdk::trap("only controllers can read stable memory");
    }
    let offset = page * BACKUP_PAGE_SIZE as u64;
    let (heap_off, heap_size) = memory::heap_address();
    let memory_end = heap_off + heap_size;
    if offset > memory_end {
        return Default::default();
    }
    let chunk_size = (BACKUP_PAGE_SIZE as u64).min(memory_end - offset) as usize;
    // Security fix: Initialize memory before use to prevent reading uninitialized data
    let mut buf = vec![0u8; chunk_size];
    api::stable::stable_read(offset, &mut buf);
    vec![(page, ByteBuf::from(buf))]
}

fn resolve_handle<'a>(state: &'a State, handle: Option<&'a String>) -> Option<&'a User> {
    match handle {
        Some(handle) => state.user(handle),
        None => Some(state.principal_to_user(caller())?),
    }
}
