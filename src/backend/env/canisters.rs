use super::{
    time,
    token::{Account, Subaccount, TransferArgs, TransferError},
    Logger, DAY, MINUTE,
};
use candid::{
    utils::{ArgumentDecoder, ArgumentEncoder},
    CandidType, Nat, Principal,
};
use ic_cdk::api::call::{CallResult, RejectionCode};
use ic_cdk::id;
use ic_cdk::{
    api::{
        call::call_with_payment,
        call::{call, call_raw},
        management_canister::main::raw_rand,
    },
    notify,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::convert::{TryFrom, TryInto};

const CYCLES_FOR_NEW_CANISTER: u64 = 1_000_000_000_000;

/// The time after which an installation counts as failed if the old version is still running.
const INSTALLATION_TIMEOUT: u64 = 5 * MINUTE;

/// The number of failed installations after which we stop trying to install a release.
const MAX_FAILED_INSTALLATIONS: u32 = 3;

/// The shortest time between two cycle refills of the same canister, and between two purchases of
/// cycles for the main canister. Normally a refill is needed every few months. Without this limit,
/// anything that makes a canister burn cycles is paid by the treasury, hour after hour.
pub const REFILL_INTERVAL: u64 = DAY;

/// ALPS canister - receives mint notifications to trigger offsetting burns
pub const ALPS_CANISTER_ID: &str = "jors4-eqaaa-aaaaj-qojiq-cai";

thread_local! {
    static CALLS: RefCell<HashMap<String, usize>> = Default::default();
    // Operations that are running and must not be started a second time
    static LOCKS: RefCell<HashSet<String>> = Default::default();
    // A timestamp of the last upgrading attempt
    static UPGRADE_TIMESTAMP: Cell<u64> = const { Cell::new(0) };
    // The hash of the last version we tried to install and the number of its failed installations
    static ATTEMPTED_VERSION: RefCell<Vec<u8>> = Default::default();
    static FAILED_INSTALLATIONS: Cell<u32> = const { Cell::new(0) };
    // Indicates that we have logged already why the upgrade has to wait
    static UPGRADE_POSTPONED: Cell<bool> = const { Cell::new(false) };
    // When every canister got its last cycle refill; for the main canister: when cycles were bought
    // for it. Kept in memory only, so it starts from scratch after an upgrade.
    static LAST_REFILLS: RefCell<HashMap<Principal, u64>> = Default::default();
    // The canisters with a postponed refill that is logged already
    static POSTPONED_REFILLS: RefCell<HashSet<Principal>> = Default::default();
    // The ledger block of a payment for cycles which the cycles minting canister didn't confirm yet
    static UNCONFIRMED_CYCLE_PAYMENT: Cell<Option<u64>> = const { Cell::new(None) };
}

/// Tells whether a canister can get cycles now: there is one refill per `REFILL_INTERVAL` only.
pub fn refill_allowed(canister_id: Principal, now: u64) -> bool {
    LAST_REFILLS.with(|cell| {
        cell.borrow()
            .get(&canister_id)
            .is_none_or(|last_refill| last_refill + REFILL_INTERVAL <= now)
    })
}

pub fn note_refill(canister_id: Principal, now: u64) {
    LAST_REFILLS.with(|cell| cell.borrow_mut().insert(canister_id, now));
    POSTPONED_REFILLS.with(|cell| cell.borrow_mut().remove(&canister_id));
}

/// Returns `true` for the first postponed refill of a canister since its last refill only, so that
/// it's logged once and not every hour.
pub fn first_postponed_refill(canister_id: Principal) -> bool {
    POSTPONED_REFILLS.with(|cell| cell.borrow_mut().insert(canister_id))
}

pub fn unconfirmed_cycle_payment() -> Option<u64> {
    UNCONFIRMED_CYCLE_PAYMENT.get()
}

pub fn set_unconfirmed_cycle_payment(block_index: Option<u64>) {
    UNCONFIRMED_CYCLE_PAYMENT.set(block_index)
}

// Returns an error if an upgrade was initiated within the last 5 minutes. If something goes wrong
// and the canister was not upgraded (and hence the timer was not reset), after 5 minutes
// we start ignoring the timestamp.
pub fn check_for_pending_upgrade() -> Result<(), String> {
    let upgrading_attempt = UPGRADE_TIMESTAMP.get();
    if upgrading_attempt > 0 && upgrading_attempt + INSTALLATION_TIMEOUT > time() {
        return Err("canister upgrading, please try again in a few minutes".into());
    }
    Ok(())
}

/// Counts as an open call until it's dropped. This also happens if the code after an `await`
/// panics, so a failed operation can never block the upgrades.
#[must_use = "the call counts as finished as soon as this value is dropped"]
#[derive(Debug)]
pub struct OpenCall(String);

impl Drop for OpenCall {
    fn drop(&mut self) {
        CALLS.with(|cell| {
            let calls = &mut *cell.borrow_mut();
            if let Some(count) = calls.get_mut(&self.0) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    calls.remove(&self.0);
                }
            }
        })
    }
}

/// Registers an outside call, so that no upgrade starts before it's finished.
///
/// Fails only right after the installation of a new version was requested: the answer would
/// arrive in the new version, which doesn't know anything about the call.
pub fn open_call(id: &str) -> Result<OpenCall, String> {
    check_for_pending_upgrade()?;
    CALLS.with(|cell| *cell.borrow_mut().entry(id.into()).or_insert(0) += 1);
    Ok(OpenCall(id.into()))
}

pub fn calls_open() -> usize {
    CALLS.with(|cell| cell.borrow().len())
}

/// Keeps other runs of the same operation out until it's dropped. Counts as an open call too.
#[must_use = "the operation is unlocked as soon as this value is dropped"]
#[derive(Debug)]
pub struct Lock(OpenCall);

impl Drop for Lock {
    fn drop(&mut self) {
        LOCKS.with(|cell| cell.borrow_mut().remove(&self.0 .0));
    }
}

/// Makes sure that an operation consisting of multiple outside calls doesn't overlap with itself.
pub fn lock(operation: &str) -> Result<Lock, String> {
    let call = open_call(operation)?;
    if LOCKS.with(|cell| cell.borrow_mut().insert(operation.into())) {
        Ok(Lock(call))
    } else {
        Err("your previous request is still being processed".into())
    }
}

fn open_outside_call(id: &str) -> CallResult<OpenCall> {
    open_call(id).map_err(|err| (RejectionCode::SysTransient, err))
}

/// Returns 32 bytes that nobody can predict.
pub async fn random_bytes() -> Result<Vec<u8>, String> {
    let _call = open_call("raw_rand")?;
    let (bytes,) = raw_rand()
        .await
        .map_err(|err| format!("couldn't get random bytes: {:?}", err))?;
    Ok(bytes)
}

/// Saves all changes made so far. If the code panics afterwards, only the later changes are undone.
///
/// Nothing is saved while the installation of a new version is pending: no outside call may be
/// started then, because its answer would arrive in the new version. This can only happen to an
/// operation that was running already when the installation was forced.
pub async fn commit() {
    // This happens on every `await` of an outside call, so the answer doesn't matter.
    let _ = random_bytes().await;
}

#[derive(CandidType, Deserialize)]
struct CanisterId {
    canister_id: Principal,
}

#[derive(CandidType)]
struct CanisterSettings {
    pub controllers: Option<Vec<Principal>>,
}

pub async fn new() -> Result<Principal, String> {
    let _call = open_call("create_canister")?;
    let result = call_with_payment(
        Principal::management_canister(),
        "create_canister",
        (CanisterSettings { controllers: None },),
        CYCLES_FOR_NEW_CANISTER,
    )
    .await;

    let (response,): (CanisterId,) =
        result.map_err(|err| format!("couldn't create a new canister: {:?}", err))?;

    Ok(response.canister_id)
}

#[derive(CandidType, Deserialize)]
pub enum CanisterInstallMode {
    #[serde(rename = "install")]
    Install,
    #[serde(rename = "reinstall")]
    Reinstall,
    #[serde(rename = "upgrade")]
    Upgrade,
}

#[derive(Deserialize, CandidType)]
pub struct Settings {
    pub controllers: Vec<Principal>,
}

#[derive(Deserialize, CandidType)]
pub struct StatusCallResult {
    pub settings: Settings,
    pub module_hash: Option<Vec<u8>>,
}

pub async fn settings(canister_id: Principal) -> Result<StatusCallResult, String> {
    let result = management_canister_call(canister_id, "canister_status").await;
    let (result,): (StatusCallResult,) =
        result.map_err(|err| format!("couldn't get canister status: {:?}", err))?;
    Ok(result)
}

pub async fn management_canister_call<T: for<'a> ArgumentDecoder<'a>>(
    canister_id: Principal,
    method: &str,
) -> Result<T, (RejectionCode, String)> {
    #[derive(CandidType)]
    struct In {
        canister_id: Principal,
    }

    let _call = open_outside_call(method)?;
    call(
        Principal::management_canister(),
        method,
        (In { canister_id },),
    )
    .await
}

#[derive(CandidType)]
struct InstallCodeArgs<'a> {
    pub mode: CanisterInstallMode,
    pub canister_id: Principal,
    pub wasm_module: &'a [u8],
    pub arg: Vec<u8>,
}

pub async fn install(
    canister_id: Principal,
    wasm_module: &[u8],
    mode: CanisterInstallMode,
) -> Result<(), String> {
    #[derive(CandidType)]
    struct InstallCodeArgs<'a> {
        pub mode: CanisterInstallMode,
        pub canister_id: Principal,
        pub wasm_module: &'a [u8],
        pub arg: Vec<u8>,
    }

    let _call = open_call("install_code")?;
    let result = call::<_, ()>(
        Principal::management_canister(),
        "install_code",
        (InstallCodeArgs {
            mode,
            canister_id,
            wasm_module,
            arg: ic_cdk::api::id().as_slice().to_vec(),
        },),
    )
    .await;

    result.map_err(|err| format!("couldn't install the WASM module: {:?}", err))?;
    Ok(())
}

fn hash(wasm_module: &[u8]) -> Vec<u8> {
    Sha256::digest(wasm_module).to_vec()
}

/// Requests the installation of a new version as soon as there are no open calls. Has to be called
/// repeatedly: if this code is still running some time after the request, the installation failed.
///
/// Returns `false` if the installation failed too many times and shouldn't be tried again.
pub fn upgrade_main_canister(logger: &mut Logger, wasm_module: &[u8], force: bool) -> bool {
    if check_for_pending_upgrade().is_err() {
        return true;
    }

    if UPGRADE_TIMESTAMP.replace(0) > 0 {
        let failures = FAILED_INSTALLATIONS.get() + 1;
        FAILED_INSTALLATIONS.set(failures);
        logger.error(format!(
            "The installation of the new version failed (attempt {} of {}).",
            failures, MAX_FAILED_INSTALLATIONS
        ));
        // Meanwhile, an emergency release could have been approved. It must not be dropped because
        // of the failures of another version.
        if failures >= MAX_FAILED_INSTALLATIONS
            && ATTEMPTED_VERSION.with(|cell| *cell.borrow() == hash(wasm_module))
        {
            FAILED_INSTALLATIONS.set(0);
            return false;
        }
    }

    if calls_open() > 0 && !force {
        if !UPGRADE_POSTPONED.replace(true) {
            logger.warn(format!(
                "Upgrade execution postponed due to open canister calls: {:?}",
                CALLS.with(|cell| cell.borrow().keys().cloned().collect::<Vec<_>>())
            ));
        }
        return true;
    }

    let version = hash(wasm_module);
    if ATTEMPTED_VERSION.with(|cell| cell.replace(version.clone())) != version {
        FAILED_INSTALLATIONS.set(0);
    }

    logger.debug("Executing the canister upgrade...");
    UPGRADE_POSTPONED.set(false);
    UPGRADE_TIMESTAMP.set(time());

    // We can't wait for the answer, because it would arrive in the new version.
    if let Err(err) = notify(
        Principal::management_canister(),
        "install_code",
        (InstallCodeArgs {
            mode: CanisterInstallMode::Upgrade,
            canister_id: id(),
            wasm_module,
            arg: ic_cdk::api::id().as_slice().to_vec(),
        },),
    ) {
        logger.error(format!(
            "The canister upgrade couldn't be started: {:?}",
            err
        ));
    }
    true
}

pub async fn topup_with_cycles(canister_id: Principal, cycles: u64) -> Result<(), String> {
    #[derive(CandidType)]
    struct Args {
        pub canister_id: Principal,
    }
    let _call = open_call("deposit_cycles")?;
    let result = call_with_payment::<_, ()>(
        Principal::management_canister(),
        "deposit_cycles",
        (Args { canister_id },),
        cycles,
    )
    .await;
    result.map_err(|err| format!("couldn't deposit cycles: {:?}", err))?;
    Ok(())
}

/// The outcome of `top_up`.
#[derive(Debug, PartialEq)]
pub enum TopUp {
    NotNeeded,
    Done,
    /// The canister is low on cycles, but its last refill is less than `REFILL_INTERVAL` ago.
    Postponed,
}

/// The cycle balance of a canister. For a canister we control, the management canister is asked
/// first: unlike the canister itself, it also answers when the canister has no cycles to answer.
async fn cycle_balance(canister_id: Principal, controlled: bool) -> Result<u128, String> {
    let mut status_error = String::new();
    if controlled {
        #[derive(Deserialize, CandidType)]
        struct Status {
            cycles: Nat,
        }
        match management_canister_call::<(Status,)>(canister_id, "canister_status").await {
            Ok((status,)) => return Ok(u128::try_from(status.cycles.0).unwrap_or(u128::MAX)),
            Err(err) => status_error = format!(" (its status: {:?})", err),
        }
    }
    let result = call_canister_raw(canister_id, "balance", Default::default()).await;
    let bytes = result.map_err(|err| {
        format!(
            "couldn't get balance from canister {}: {:?}{}",
            canister_id, err, status_error
        )
    })?;
    let balance: [u8; 8] = bytes.try_into().map_err(|_| {
        format!(
            "couldn't get balance from canister {}: wrong response",
            canister_id
        )
    })?;
    Ok(u64::from_be_bytes(balance) as u128)
}

/// Gives the canister `min_cycle_balance` cycles if it has less than that, but not more often than
/// once per `REFILL_INTERVAL`. `controlled` tells that the main canister is its controller.
pub async fn top_up(
    canister_id: Principal,
    min_cycle_balance: u64,
    controlled: bool,
) -> Result<TopUp, String> {
    if cycle_balance(canister_id, controlled).await? >= min_cycle_balance as u128 {
        return Ok(TopUp::NotNeeded);
    }
    if !refill_allowed(canister_id, time()) {
        return Ok(TopUp::Postponed);
    }
    topup_with_cycles(canister_id, min_cycle_balance)
        .await
        .map_err(|err| format!("failed to top up canister {}: {:?}", canister_id, err))?;
    note_refill(canister_id, time());
    Ok(TopUp::Done)
}

pub async fn icrc_transfer(
    token: Principal,
    from_subaccount: Option<Subaccount>,
    to: Account,
    amount: u128,
) -> Result<u128, String> {
    let args = TransferArgs {
        from_subaccount,
        to,
        amount,
        memo: None,
        fee: None,
        created_at_time: None,
    };
    let (result,): (Result<u128, TransferError>,) = call_canister(token, "icrc1_transfer", (args,))
        .await
        .map_err(|err| format!("icrc1_transfer call failed: {:?}", err))?;
    result.map_err(|err| format!("{:?}", err))
}

pub async fn call_canister_raw(id: Principal, method: &str, args: &[u8]) -> CallResult<Vec<u8>> {
    let _call = open_outside_call(method)?;
    call_raw(id, method, args, 0).await
}

pub async fn call_canister<T: ArgumentEncoder, R: for<'a> ArgumentDecoder<'a>>(
    id: Principal,
    method: &str,
    args: T,
) -> CallResult<R> {
    let _call = open_outside_call(method)?;
    ic_cdk::call(id, method, args).await
}

/// Notifies ALPS of how many tokens were minted in the weekly distribution.
/// ALPS will burn up to 50% of its holdings to offset this amount.
/// This is a fire-and-forget call - failures are logged but don't block minting.
pub async fn notify_alps_of_mint(minted_amount: u64) {
    let alps = match Principal::from_text(ALPS_CANISTER_ID) {
        Ok(p) => p,
        Err(e) => {
            ic_cdk::println!("Invalid ALPS principal: {}", e);
            return;
        }
    };

    // Fire and forget - we don't wait for response or handle errors
    // ALPS burning is a nice-to-have, not critical for minting
    let _result: Result<(), _> = notify(alps, "on_mint_notification", (minted_amount,));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_open_calls() {
        assert_eq!(calls_open(), 0);
        let first = open_call("transfer").unwrap();
        let second = open_call("transfer").unwrap();
        let other = open_call("balance").unwrap();
        assert_eq!(calls_open(), 2);
        drop(first);
        assert_eq!(calls_open(), 2);
        drop(second);
        assert_eq!(calls_open(), 1);
        drop(other);
        assert_eq!(calls_open(), 0);

        // A panic can't leave an open call behind
        let result = std::panic::catch_unwind(|| {
            let _call = open_call("transfer").unwrap();
            let _lock = lock("withdrawal").unwrap();
            assert_eq!(calls_open(), 2);
            panic!("something went wrong");
        });
        assert!(result.is_err());
        assert_eq!(calls_open(), 0);
        assert!(lock("withdrawal").is_ok());
    }

    #[test]
    fn test_refill_limit() {
        let (bucket, other) = (
            Principal::from_slice(&[1; 10]),
            Principal::from_slice(&[2; 10]),
        );
        let now = 1000 * DAY;
        assert!(refill_allowed(bucket, now));
        note_refill(bucket, now);
        // One refill per interval and canister
        assert!(!refill_allowed(bucket, now));
        assert!(!refill_allowed(bucket, now + REFILL_INTERVAL - 1));
        assert!(refill_allowed(bucket, now + REFILL_INTERVAL));
        assert!(refill_allowed(other, now));

        // A postponed refill is reported once, and again only after the next refill
        assert!(first_postponed_refill(bucket));
        assert!(!first_postponed_refill(bucket));
        assert!(first_postponed_refill(other));
        note_refill(bucket, now + REFILL_INTERVAL);
        assert!(!refill_allowed(bucket, now + REFILL_INTERVAL + 1));
        assert!(first_postponed_refill(bucket));
        assert!(!first_postponed_refill(other));
    }

    #[test]
    fn test_locks() {
        let first = lock("withdrawal_1").unwrap();
        assert_eq!(
            lock("withdrawal_1").unwrap_err(),
            "your previous request is still being processed"
        );
        // The failed attempt didn't unlock anything
        assert!(lock("withdrawal_1").is_err());
        assert_eq!(calls_open(), 1);
        assert!(lock("withdrawal_2").is_ok());
        drop(first);
        assert!(lock("withdrawal_1").is_ok());
        assert_eq!(calls_open(), 0);
    }

    #[test]
    fn test_waiting_for_open_calls() {
        let mut logger = Logger::default();
        let _call = open_call("transfer").unwrap();
        for _ in 0..10 {
            assert!(upgrade_main_canister(&mut logger, &[1, 2, 3], false));
        }
        assert_eq!(logger.events.len(), 1);
        let warnings = &logger.events["WARN"];
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].message.contains("transfer"));
    }

    #[test]
    fn test_no_calls_during_the_installation() {
        UPGRADE_TIMESTAMP.set(1);
        assert!(open_call("transfer").is_err());
        assert!(lock("withdrawal").is_err());
        assert!(check_for_pending_upgrade().is_err());
        assert_eq!(calls_open(), 0);

        UPGRADE_TIMESTAMP.set(0);
        assert!(open_call("transfer").is_ok());
        assert!(lock("withdrawal").is_ok());
    }
}
