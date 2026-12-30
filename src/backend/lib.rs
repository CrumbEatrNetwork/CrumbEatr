use std::{cell::RefCell, collections::HashMap};

use candid::Principal;
use env::{config::CONFIG, user::User, State, *};
use ic_cdk::{api::call::reply_raw, caller};

/// Defines the guard of a method with Candid arguments, see `access::candid_guard`. A guard can't ask
/// which method was called, so every method needs one of its own.
macro_rules! candid_guard {
    ($guard:ident, $method:literal) => {
        fn $guard() -> Result<(), String> {
            crate::access::candid_guard($method)
        }
    };
}

mod access;
mod assets;
#[cfg(feature = "dev")]
mod dev_helpers;
mod env;
mod http;
mod metadata;
mod queries;
mod updates;

const BACKUP_PAGE_SIZE: u32 = 1024 * 1024;

thread_local! {
    static STATE: RefCell<State> = Default::default();
}

pub fn read<F, R>(f: F) -> R
where
    F: FnOnce(&State) -> R,
{
    STATE.with(|cell| f(&cell.borrow()))
}

pub fn mutate<F, R>(f: F) -> R
where
    F: FnOnce(&mut State) -> R,
{
    // Archived posts are only cached as long as someone could hold a reference to them. Nobody can
    // at this point, so make sure that the cache doesn't grow from one update to the next.
    env::post::clear_cache();
    STATE.with(|cell| f(&mut cell.borrow_mut()))
}

fn parse<'a, T: serde::Deserialize<'a>>(bytes: &'a [u8]) -> T {
    serde_json::from_slice(bytes).expect("couldn't parse the input")
}

fn try_parse<'a, T: serde::Deserialize<'a>>(bytes: &'a [u8]) -> Result<T, String> {
    serde_json::from_slice(bytes).map_err(|err| format!("couldn't parse the input: {}", err))
}

fn reply<T: serde::Serialize>(data: T) {
    reply_raw(serde_json::json!(data).to_string().as_bytes());
}

fn stable_to_heap_core() -> Result<(), String> {
    STATE.with(|cell| cell.replace(env::memory::stable_to_heap()));
    mutate(|state| state.load())
}

fn optional(s: String) -> Option<String> {
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

pub fn performance_counter(_n: u32) -> u64 {
    #[cfg(test)]
    return 0;
    #[cfg(not(test))]
    ic_cdk::api::performance_counter(_n)
}
pub fn id() -> Principal {
    #[cfg(test)]
    return Principal::anonymous();
    #[cfg(not(test))]
    ic_cdk::id()
}

pub fn time() -> u64 {
    #[cfg(test)]
    return 0;
    #[cfg(not(test))]
    ic_cdk::api::time()
}

// Inspect incoming ingress messages to reject unauthorized calls at zero cycle cost
// This provides cycle drain protection by rejecting messages before they consume resources
#[ic_cdk::inspect_message]
fn inspect_message() {
    use ic_cdk::api::{call, is_controller};

    let (method, caller, argument_size) =
        (call::method_name(), caller(), call::arg_data_raw_size());
    let accepted = read(|state| {
        access::accepts(
            state,
            &method,
            caller,
            is_controller(&caller),
            argument_size,
        )
    });
    if !accepted {
        return;
    }
    // A member's devices change rarely. More changes than that are turned away here.
    if method == "push_device" && !env::push::device_changes_left(caller, time()) {
        return;
    }
    let argument = call::arg_data_raw();
    if access::is_cheap_to_decode(&method, &argument)
        && (argument_size <= access::DEFAULT_ARGUMENT_SIZE
            || access::can_decode(&method, &argument))
    {
        call::accept_message();
    }
}
