use self::canisters::{icrc_transfer, upgrade_main_canister};
use self::invoices::{Invoice, USER_ICP_SUBACCOUNT};
// Poll import is used for pattern matching (Extension::Poll) and test construction
#[allow(unused_imports)]
use self::post::{archive_cold_posts, Extension, Poll, Post, PostId};
use self::proposals::{Payload, Release, Status};
use self::reports::Report;
use self::token::{account, TransferArgs};
use self::user::{Notification, Predicate, UserFilter};
use crate::assets::export_token_supply;
use crate::env::user::CreditsDelta;
use crate::proposals::Proposal;
use crate::token::{Account, Token, Transaction};
use crate::{assets, id, mutate, performance_counter, read, time};
use candid::Principal;
use config::{CONFIG, ICP_CYCLES_PER_XDR};
use ic_cdk::api::stable::stable_size;
use ic_cdk::api::{self, canister_balance};
use ic_cdk_timers::set_timer;
use ic_ledger_types::{AccountIdentifier, DEFAULT_SUBACCOUNT, MAINNET_LEDGER_CANISTER_ID};
use invoices::Invoices;
use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;
use sha2::{Digest, Sha256};
use std::cell::{Cell, RefCell};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use user::{Avatar, Draft, User, UserId};

pub mod canisters;
pub mod config;
pub mod invoices;
pub mod memory;
pub mod post;
pub mod proposals;
pub mod push;
pub mod reports;
pub mod search;
pub mod storage;
pub mod token;
pub mod user;

pub type Credits = u64;
pub type Blob = ByteBuf;
pub type Time = u64;

/// The maximal number of characters in log messages, accounting entries and notifications.
const MAX_LOG_LENGTH: usize = 1000;

/// The maximal number of characters of a reason for a report or a clean-up in our messages.
const MAX_QUOTED_REASON_LENGTH: usize = 500;

/// Following is free, so it must not be usable for sending messages to many people.
const MAX_FOLLOW_NOTIFICATIONS_PER_HOUR: usize = 10;
const MAX_QUOTED_BIO_LENGTH: usize = 100;

/// Posts that are still being uploaded are kept in the heap until they are complete.
const MAX_DRAFT_AGE: Time = HOUR;
const MAX_DRAFT_EXTENSION_SIZE: usize = 4 * 1024;
const MAX_SIZE_OF_ALL_DRAFTS: usize = 256 * 1024 * 1024;

const MAX_REALM_CONTROLLERS: usize = 25;

/// Names with a special meaning and names that would make a user look like a part of the team.
const RESERVED_USER_NAMES: &[&str] = &[
    "admin",
    "administrator",
    "all",
    "arbiter",
    "arbiters",
    "crumbeatr",
    "dao",
    "mod",
    "moderator",
    "official",
    "security",
    "staff",
    "support",
    "system",
    "team",
];

pub const MINUTE: u64 = 60000000000_u64;
pub const HOUR: u64 = 60 * MINUTE;
pub const DAY: u64 = 24 * HOUR;
pub const WEEK: u64 = 7 * DAY;

/// The length of a principal written as text, the longest handle a user can be found by.
const MAX_USER_HANDLE_LENGTH: usize = 63;

#[derive(Clone, Deserialize, Serialize)]
pub struct Event {
    pub timestamp: u64,
    pub level: String,
    pub message: String,
}

#[derive(Serialize, Deserialize)]
pub struct Stats {
    minting_ratio: u64,
    e8s_revenue_per_1k: u64,
    e8s_for_one_xdr: u64,
    team_tokens: HashMap<UserId, Token>,
    users: usize,
    credits: Credits,
    canister_cycle_balance: u64,
    burned_credits: i64,
    burned_credits_total: Credits,
    total_revenue_shared: u64,
    total_rewards_shared: u64,
    posts: usize,
    comments: usize,
    account: String,
    last_weekly_chores: u64,
    last_daily_chores: u64,
    last_hourly_chores: u64,
    arbiters: Vec<UserId>,
    state_size: u64,
    active_users: usize,
    invited_users: usize,
    buckets: Vec<(String, u64)>,
    users_online: usize,
    last_upgrade: u64,
    module_hash: String,
    canister_id: Principal,
    circulating_supply: u64,
    meta: String,

    fees_burned: Token,
    volume_day: Token,
    volume_week: Token,
    max_holder_tokens: Token,
}

pub type RealmId = String;

#[derive(Default, Serialize, Deserialize)]
pub struct Realm {
    pub cleanup_penalty: Credits,
    pub controllers: BTreeSet<UserId>,
    pub description: String,
    pub filter: UserFilter,
    pub label_color: String,
    pub last_setting_update: u64,
    pub last_update: u64,
    logo: String,
    pub num_members: u64,
    pub num_posts: usize,
    pub revenue: Credits,
    theme: String,
    pub whitelist: BTreeSet<UserId>,
    pub created: Time,
    // Root posts assigned to the realm
    pub posts: Vec<PostId>,
    #[serde(default)]
    pub adult_content: bool,
}

impl Realm {
    /// Validates all Realm fields to prevent unbounded data storage.
    ///
    /// # Errors
    /// Returns an error string if any field exceeds its maximum allowed length:
    /// - logo: CONFIG.max_realm_logo_len (16KB), stored with the base64 encoding
    /// - label_color: 10 characters
    /// - description: 2000 characters
    /// - theme: 400 characters
    /// - whitelist: 100 users
    /// - controllers: 25 users
    ///
    /// The colors of the label and of the theme have to be valid.
    fn validate(&self) -> Result<(), String> {
        // Base64 needs 4 characters for 3 bytes.
        if self.logo.len() > CONFIG.max_realm_logo_len.div_ceil(3) * 4 {
            return Err("logo too big".into());
        }

        if self.label_color.len() > 10
            || !self.label_color.is_empty() && !valid_color(&self.label_color)
        {
            return Err("label color invalid".into());
        }

        if self.description.len() > 2000 {
            return Err("description too long".into());
        }

        if self.theme.len() > 400 || !self.theme.is_empty() && !valid_theme(&self.theme) {
            return Err("theme invalid".into());
        }

        if self.whitelist.len() > 100 {
            return Err("whitelist too long".into());
        }

        if self.controllers.len() > MAX_REALM_CONTROLLERS {
            return Err("too many controllers".into());
        }

        Ok(())
    }
}

/// Colors are inserted into the stylesheet of the page, so only hex codes and color names are
/// allowed.
fn valid_color(color: &str) -> bool {
    match color.strip_prefix('#') {
        Some(code) => {
            (3..=8).contains(&code.len()) && code.bytes().all(|byte| byte.is_ascii_hexdigit())
        }
        None => {
            (1..=30).contains(&color.len()) && color.bytes().all(|byte| byte.is_ascii_alphabetic())
        }
    }
}

/// Themes are JSON objects with colors and numeric factors.
fn valid_theme(theme: &str) -> bool {
    serde_json::from_str::<BTreeMap<String, serde_json::Value>>(theme)
        .map(|theme| {
            theme.values().all(|value| match value {
                serde_json::Value::String(color) => valid_color(color),
                value => value.is_number(),
            })
        })
        .unwrap_or_default()
}

#[derive(Default, Serialize, Deserialize)]
pub struct Summary {
    pub title: String,
    description: String,
    items: Vec<String>,
}

/// A part of the weekly payout.
struct PayoutShare {
    user_id: UserId,
    /// Paid out rewards in credits
    rewards: Credits,
    rewards_e8s: u64,
    revenue_e8s: u64,
}

struct Payout {
    shares: Vec<PayoutShare>,
    /// Distributed revenue in credits
    revenue: i64,
}

impl Payout {
    /// Returns the amount of ICP needed for the payout.
    fn total(&self) -> u64 {
        self.shares
            .iter()
            .map(|share| share.rewards_e8s + share.revenue_e8s)
            .sum()
    }
}

/// Pending dev nomination — devs vote on a user's profile to grant dev status.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DevNomination {
    pub target: UserId,
    pub nominated_by: UserId,
    pub approved_by: Vec<UserId>,
    pub rejected_by: Vec<UserId>,
    pub timestamp: Time,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InviteDetails {
    pub timestamp: Time,
    // The credits were taken from the inviter already. If not, the invite was created by an older
    // version and the inviter pays once it's used.
    pub prepaid: bool,
}

impl InviteDetails {
    fn expiration(&self) -> Time {
        self.timestamp + CONFIG.invite_expiration_days * DAY
    }
}

#[derive(Default, Serialize, Deserialize)]
pub struct State {
    pub burned_cycles: i64,
    pub burned_cycles_total: Credits,
    pub posts: BTreeMap<PostId, Post>,
    pub users: BTreeMap<UserId, User>,
    pub principals: HashMap<Principal, UserId>,
    pub next_post_id: PostId,
    pub next_user_id: UserId,
    pub accounting: Invoices,
    pub storage: storage::Storage,
    pub last_weekly_chores: u64,
    pub last_daily_chores: u64,
    pub last_hourly_chores: u64,
    pub logger: Logger,
    pub invites: BTreeMap<String, (UserId, Credits)>,
    // Invites of older versions are added here by the first daily chores.
    #[serde(default)]
    pub invite_details: BTreeMap<String, InviteDetails>,
    pub realms: BTreeMap<RealmId, Realm>,

    #[serde(skip)]
    pub balances: HashMap<Account, Token>,

    /// Cached maximum token balance (excluding users 0 and 2)
    /// Updated hourly for RBC (Relative Base Cap) calculations
    #[serde(skip)]
    pub max_holder_tokens: Token,

    #[serde(default)]
    pub allowances: HashMap<(Account, Account), token::AllowanceData>,

    // Transaction deduplication: (from, to, amount, created_at_time) -> (tx_index, recorded_at)
    #[serde(skip)]
    pub transaction_dedup: HashMap<(Account, Account, u128, u64), (u128, u64)>,

    // Rate limiting: principal -> (request_count, window_start_time)
    #[serde(skip)]
    pub rate_limiter: HashMap<Principal, (u64, u64)>,

    // Wallets that the users want to link to their accounts
    #[serde(skip)]
    pub expected_cold_wallets: BTreeMap<UserId, Principal>,

    total_revenue_shared: u64,
    total_rewards_shared: u64,

    pub proposals: Vec<Proposal>,
    pub ledger: Vec<Transaction>,

    pub team_tokens: HashMap<UserId, Token>,

    pub memory: memory::Memory,

    // This runtime flag has to be set in order to mint new tokens.
    #[serde(skip)]
    pub minting_mode: bool,
    #[serde(skip)]
    pub module_hash: String,
    #[serde(skip)]
    pub last_upgrade: u64,

    #[serde(skip)]
    pub emergency_binary: Vec<u8>,
    #[serde(skip)]
    pub emergency_votes: BTreeMap<Principal, Token>,
    #[serde(skip)]
    pub emergency_release_timestamp: Time,

    pending_polls: BTreeSet<PostId>,

    pub root_posts: usize,

    e8s_for_one_xdr: u64,

    last_revenues: VecDeque<u64>,

    pub tag_subscribers: HashMap<String, usize>,

    pub distribution_reports: Vec<Summary>,

    migrations: BTreeSet<UserId>,

    pub posts_with_tags: Vec<PostId>,

    /// Pending dev nominations (target_user_id -> nomination).
    #[serde(default)]
    pub dev_nominations: HashMap<UserId, DevNomination>,

    // Indicates whether the end of the stable memory contains a valid heap snapshot.
    #[serde(skip)]
    pub backup_exists: bool,

    #[serde(skip)]
    pub last_archive: u64,

    // Users who withdrew their ICP while an approved release was waiting for its installation.
    #[serde(skip)]
    pub withdrawals_before_release: BTreeSet<UserId>,
}

thread_local! {
    // The chores that were started and didn't come to an end yet.
    static UNFINISHED_CHORES: RefCell<Vec<&'static str>> = Default::default();
    // Set while the last attempt to refresh the ICP/XDR rate has failed.
    static XDR_RATE_IS_OLD: Cell<bool> = Default::default();
}

#[derive(Default, Deserialize, Serialize)]
pub struct Logger {
    pub events: BTreeMap<String, Vec<Event>>,
}

impl Logger {
    pub fn critical<T: ToString>(&mut self, message: T) {
        self.log(message, "CRITICAL".to_string());
    }

    pub fn error<T: ToString>(&mut self, message: T) {
        self.log(message, "ERROR".to_string());
    }

    pub fn warn<T: ToString>(&mut self, message: T) {
        self.log(message, "WARN".to_string());
    }

    pub fn debug<T: ToString>(&mut self, message: T) {
        self.log(message, "DEBUG".to_string());
    }

    pub fn info<T: ToString>(&mut self, message: T) {
        self.log(message, "INFO".to_string());
    }

    /// The regular reports about archived posts have a list of their own, so that they don't
    /// push other entries out of the log.
    pub fn archiving<T: ToString>(&mut self, message: T) {
        self.log(message, "ARCHIVING".to_string());
    }

    pub fn log<T: ToString>(&mut self, message: T, level: String) {
        let event = Event {
            timestamp: time(),
            message: shorten(&message.to_string(), MAX_LOG_LENGTH),
            level,
        };
        self.events
            .entry(event.level.clone())
            .and_modify(|list| {
                list.push(event.clone());
                while list.len() > 300 {
                    list.remove(0);
                }
            })
            .or_insert(vec![event]);
    }
}

/// Cuts off everything that doesn't fit into the given number of characters.
pub fn shorten(text: &str, max_chars: usize) -> String {
    match text.char_indices().nth(max_chars) {
        Some((end, _)) => format!("{}…", &text[..end]),
        None => text.into(),
    }
}

/// Returns a text written by a user as code, so that it's always displayed as it is. Otherwise, it
/// could contain links or images that look like a part of our own message.
pub fn quote(text: &str, max_chars: usize) -> String {
    let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
    format!("`{}`", shorten(&text.replace('`', "'"), max_chars))
}

/// Queries fail if they need more than 5 billion instructions. Long scans have to stop before that
/// and return what they found so far.
pub fn within_query_budget<T>(_: &T) -> bool {
    performance_counter(0) < 4_000_000_000
}

#[derive(PartialEq)]
pub enum Destination {
    Rewards,
    Credits,
}

impl State {
    pub fn tags_cost(&self, tags: Box<dyn Iterator<Item = &'_ String> + '_>) -> Credits {
        // `#Foo` and `#foo` in one post are the same hashtag and paid once.
        tags.map(|tag| tag.to_lowercase())
            .collect::<BTreeSet<_>>()
            .iter()
            .filter_map(|tag| self.tag_subscribers.get(tag))
            .sum::<usize>() as Credits
    }

    /// Adds the post to the list of posts with hashtags. The list is read from its end and has to
    /// stay sorted, so an older post goes to its own place and doesn't move up.
    pub fn list_post_with_tags(&mut self, id: PostId) {
        if let Err(place) = self.posts_with_tags.binary_search(&id) {
            self.posts_with_tags.insert(place, id);
        }
    }

    /// Announces the wallet that the caller wants to link to their account. After that, the wallet
    /// has to confirm this with `link_cold_wallet`.
    pub fn expect_cold_wallet(
        &mut self,
        caller: Principal,
        wallet: Principal,
    ) -> Result<(), String> {
        let user = self.principal_to_user(caller).ok_or("no user found")?;
        self.check_new_cold_wallet(user, wallet)?;
        let user_id = user.id;
        self.expected_cold_wallets.insert(user_id, wallet);
        Ok(())
    }

    fn check_new_cold_wallet(&self, user: &User, wallet: Principal) -> Result<(), String> {
        if wallet == Principal::anonymous() {
            return Err("invalid principal".into());
        }
        if self.principals.contains_key(&wallet) {
            return Err("this wallet is linked already".into());
        }
        if user.cold_wallet.is_some() {
            return Err("this user has already a cold wallet".into());
        }
        Ok(())
    }

    /// Links the calling wallet to the user. Both sides have to agree: otherwise, everyone could
    /// link their wallet to the account of someone else.
    pub fn link_cold_wallet(&mut self, caller: Principal, user_id: UserId) -> Result<(), String> {
        let user = self.users.get(&user_id).ok_or("no user found")?;
        self.check_new_cold_wallet(user, caller)?;
        if self.expected_cold_wallets.get(&user_id) != Some(&caller) {
            return Err("the owner of the account has to approve this wallet first".into());
        }
        self.expected_cold_wallets.remove(&user_id);
        let user = self.users.get_mut(&user_id).ok_or("no user found")?;
        user.cold_wallet = Some(caller);
        user.cold_balance = self
            .balances
            .get(&account(caller))
            .copied()
            .unwrap_or_default();
        self.principals.insert(caller, user.id);
        Ok(())
    }

    pub fn unlink_cold_wallet(&mut self, caller: Principal) -> Result<(), String> {
        if self.voted_on_pending_proposal(caller) {
            return Err("a vote on a pending proposal detected".into());
        }
        // Block cold wallet unlinking for frozen users
        if self
            .principal_to_user_or_cold_wallet(caller)
            .map(|user| user.frozen())
            .unwrap_or(false)
        {
            return Err("cannot unlink cold wallet of a frozen account".into());
        }
        // Both the user and the linked wallet can undo the linking.
        let user_id = self
            .principal_to_user_or_cold_wallet(caller)
            .map(|user| user.id);
        if let Some(user) = user_id.and_then(|id| self.users.get_mut(&id)) {
            let principal = user.cold_wallet.take();
            user.cold_balance = 0;
            if let Some(principal) = principal {
                self.principals.remove(&principal);
            }
        }
        Ok(())
    }

    pub fn voted_on_pending_proposal(&self, principal: Principal) -> bool {
        self.emergency_votes.contains_key(&principal)
            || self
                .principal_to_user_or_cold_wallet(principal)
                .map(|user| {
                    self.proposals.iter().any(|proposal| {
                        proposal.status == Status::Open
                            && proposal
                                .bulletins
                                .iter()
                                .any(|(user_id, _, _)| &user.id == user_id)
                    })
                })
                .unwrap_or_default()
    }

    pub async fn finalize_upgrade() {
        let current_hash = canisters::settings(id())
            .await
            .ok()
            .and_then(|s| s.module_hash.map(hex::encode))
            .unwrap_or_default();
        mutate(|state| {
            state.module_hash.clone_from(&current_hash);
            state.logger.debug(format!(
                "Upgrade succeeded: new version is `{}`.",
                current_hash.get(..8).unwrap_or("unknown")
            ));
        });
    }

    /// Returns `true` if there is an approved release that still has to be installed.
    pub fn execute_pending_upgrade(&mut self, force: bool) -> bool {
        let Some(release) = pending_release(&self.proposals) else {
            return false;
        };
        if upgrade_main_canister(&mut self.logger, &release.binary, force) {
            return true;
        }
        for proposal in &mut self.proposals {
            if let Payload::Release(release) = &mut proposal.payload {
                if proposal.status == Status::Executed {
                    release.binary.clear();
                }
            }
        }
        self.logger
            .critical("The approved release can't be installed and was dropped.");
        false
    }

    /// Returns `true` if there is an approved emergency release that still has to be installed.
    pub fn execute_pending_emergency_upgrade(&mut self, force: bool) -> bool {
        if !self.emergency_release_approved() {
            return false;
        }
        if upgrade_main_canister(&mut self.logger, &self.emergency_binary, force) {
            return true;
        }
        self.emergency_binary.clear();
        self.emergency_votes.clear();
        self.logger
            .critical("The emergency release can't be installed and was dropped.");
        false
    }

    fn emergency_release_approved(&self) -> bool {
        if self.emergency_binary.is_empty() {
            return false;
        }
        let (votes, voting_power) = self.votes_for_emergency_release();
        votes > 0 && votes * 100 >= voting_power * CONFIG.proposal_approval_threshold as u64
    }

    /// Returns all votes and the total voting power.
    fn votes_for_emergency_release(&self) -> (Token, Token) {
        let votes = self.emergency_votes.values().sum::<Token>();
        let voting_power = self.total_voting_power(time(), votes, |id| {
            self.emergency_votes.contains_key(&self.users[id].principal)
        });
        (votes, voting_power)
    }

    pub fn set_emergency_release(&mut self, binary: Vec<u8>, now: Time) {
        self.emergency_binary = binary;
        self.emergency_votes.clear();
        self.emergency_release_timestamp = now;
    }

    /// Votes lock the tokens of the voters, so a release can't wait for an approval forever.
    fn check_emergency_release(&mut self, now: Time) {
        if self.emergency_binary.is_empty() {
            return;
        }
        if now < self.emergency_release_timestamp + CONFIG.proposal_voting_period_days * DAY {
            self.logger.info("An emergency release is pending! 🚨");
            return;
        }
        self.emergency_binary.clear();
        self.emergency_votes.clear();
        self.logger
            .info("The emergency release didn't get enough votes and has expired.");
    }

    fn execute_proposals(&mut self, now: Time) {
        for proposal_id in self
            .proposals
            .iter()
            .filter_map(|p| (p.status == Status::Open).then_some(p.id))
            .collect::<Vec<_>>()
        {
            // Errors are logged by the called function
            let _ = proposals::execute_proposal(self, proposal_id, now);
        }
    }

    /// Tells if an approved release waits for its installation.
    pub fn release_pending(&self) -> bool {
        pending_release(&self.proposals).is_some() || self.emergency_release_approved()
    }

    /// Has to be checked before starting anything new that depends on other canisters. A release
    /// can only be installed if there are no open calls, so new ones could postpone it forever.
    pub fn accepts_new_calls(&self) -> Result<(), String> {
        canisters::check_for_pending_upgrade()?;
        if self.release_pending() {
            return Err(
                "a new version is being installed, please try again in a few minutes".into(),
            );
        }
        Ok(())
    }

    /// Tries to install the approved release every few seconds until there is nothing to install.
    pub fn install_release_soon() {
        thread_local! {
            static SCHEDULED: Cell<bool> = const { Cell::new(false) };
        }
        if !read(|state| state.release_pending()) || SCHEDULED.replace(true) {
            return;
        }
        set_timer(std::time::Duration::from_secs(5), || {
            SCHEDULED.set(false);
            mutate(|state| {
                state.execute_pending_emergency_upgrade(false)
                    || state.execute_pending_upgrade(false)
            });
            State::install_release_soon();
        });
    }

    pub fn clean_up_realm(
        &mut self,
        principal: Principal,
        post_id: PostId,
        reason: String,
    ) -> Result<(), String> {
        if reason.len() > CONFIG.max_report_length {
            return Err("reason too long".into());
        }
        let controller = self.principal_to_user(principal).ok_or("no user found")?.id;
        let post = Post::get(self, &post_id).ok_or("no post found")?;
        if post.parent.is_some() {
            return Err("only root posts can be moved out of realms".into());
        }
        let realm_id = post.realm.as_ref().cloned().ok_or("no realm id found")?;
        let realm = self.realms.get(&realm_id).ok_or("no realm found")?;

        if post.creation_timestamp() < realm.last_setting_update {
            return Err(
                "cannot move out posts created before the latest realm parameter changes".into(),
            );
        }

        let post_user = post.user;
        if !realm.controllers.contains(&controller) {
            return Err("only realm controller can clean up".into());
        }
        let penalty = if realm_id == CONFIG.dao_realm {
            if self.proposals.iter().any(|p| p.post_id == post_id) {
                return Err("proposals cannot be moved out of this realm".into());
            }
            0
        } else {
            realm.cleanup_penalty
        };
        let user = self.users.get_mut(&post_user).ok_or("no user found")?;
        let user_principal = user.principal;
        let realm_member = user.realms.contains(&realm_id);
        let msg = format!(
            "post [{0}](#/post/{0}) was moved out of realm /{1}: {2}",
            post_id,
            realm_id,
            quote(&reason, MAX_QUOTED_REASON_LENGTH)
        );
        user.change_rewards(-(penalty as i64), &msg);
        let user_id = user.id;
        let penalty = penalty.min(user.credits());
        // if user has no credits left, ignore the error
        let _ = self.charge(user_id, penalty, msg);
        post::change_realm(self, post_id, None);
        let realm = self.realms.get_mut(&realm_id).expect("no realm found");
        let prev_len = realm.posts.len();
        realm.posts.retain(|id| id != &post_id);
        if realm.posts.len() < prev_len {
            realm.num_posts = realm.num_posts.saturating_sub(1);
        }
        if realm_member {
            self.toggle_realm_membership(user_principal, realm_id);
        }
        Ok(())
    }

    pub fn active_voters(&self, time: u64) -> Box<dyn Iterator<Item = (UserId, Token)> + '_> {
        Box::new(
            self.users
                .values()
                .filter(move |user| {
                    user.active_within_weeks(time, CONFIG.voting_power_activity_weeks)
                })
                .map(move |user| (user.id, user.total_balance())),
        )
    }

    pub fn active_voting_power(&self, time: u64) -> Token {
        self.active_voters(time).map(|(_, balance)| balance).sum()
    }

    /// Returns the voting power a decision is compared to. Everyone who voted counts with the
    /// balance they voted with, all others only if they're active. Otherwise, a minority could
    /// decide with tokens which are not a part of the total.
    pub fn total_voting_power(
        &self,
        time: u64,
        votes: Token,
        voted: impl Fn(&UserId) -> bool,
    ) -> Token {
        votes
            + self
                .active_voters(time)
                .filter_map(|(id, balance)| (!voted(&id)).then_some(balance))
                .sum::<Token>()
    }

    pub fn spend_to_user_rewards<T: ToString>(&mut self, user_id: UserId, amount: Credits, log: T) {
        let user = self.users.get_mut(&user_id).expect("no user found");
        user.change_rewards(amount as i64, log);
        self.burned_cycles = self.burned_cycles.saturating_sub(amount as i64);
    }

    pub fn spend<T: ToString>(&mut self, amount: Credits, log: T) {
        if amount > 5 {
            self.logger.info(format!(
                "Spent `{}` credits on {}.",
                amount,
                log.to_string()
            ));
        }
        self.burned_cycles = self.burned_cycles.saturating_sub(amount as i64);
    }

    /// Stores a user's avatar JPEG in a storage bucket and records the reference on the user.
    ///
    /// CHARGE-LAST ordering (deliberate): nothing is charged before the fallible bucket write,
    /// so a trap or error can never strand a debit. The lock makes sure that a user can't start
    /// many writes with credits that are only enough for one.
    pub async fn set_avatar(caller: Principal, blob: Vec<u8>) -> Result<(), String> {
        if blob.is_empty() || blob.len() > CONFIG.max_avatar_size_bytes {
            return Err("avatar too big".into());
        }

        // Advisory affordability pre-check: gives an early clean error. Raceable, but with
        // charge-last a balance drained mid-write just yields "no avatar"; the stored picture is
        // erased again.
        read(|state| {
            state.accepts_new_calls()?;
            let user = state.principal_to_user(caller).ok_or("user not found")?;
            if user.credits() < CONFIG.avatar_cost {
                return Err("insufficient credits".to_string());
            }
            Ok(())
        })?;

        let _lock = canisters::lock(&format!("avatar_update_{}", caller))?;

        // Write first. May create a bucket (extra awaits + cycles) or return Err; since nothing
        // is charged yet, a failure strands nothing.
        let (bucket_id, offset) = storage::Storage::write_to_bucket(&blob).await?;

        // Charge + set avatar together in one synchronous mutate with no trailing await.
        mutate(|state| {
            state.finish_avatar_update(caller, (bucket_id.to_string(), offset, blob.len()))
        })
    }

    /// Charges the user for a stored avatar and puts it in place. The avatar that isn't used after
    /// that is erased: the old one, or the new one if it couldn't be put in place.
    fn finish_avatar_update(&mut self, caller: Principal, avatar: Avatar) -> Result<(), String> {
        let result = self.replace_avatar(caller, avatar.clone());
        let unused = match &result {
            Ok(old) => old.clone(),
            Err(_) => Some(avatar),
        };
        self.storage.schedule_avatar_erasure(unused);
        result.map(|_| ())
    }

    /// Returns the avatar that the user had before.
    fn replace_avatar(
        &mut self,
        caller: Principal,
        avatar: Avatar,
    ) -> Result<Option<Avatar>, String> {
        let user_id = self.principal_to_user(caller).ok_or("user not found")?.id;
        self.charge(user_id, CONFIG.avatar_cost, "avatar update")?;
        self.settle_upload(caller, avatar.2);
        let user = self.users.get_mut(&user_id).ok_or("user not found")?;
        Ok(user.avatar.replace(avatar))
    }

    /// Has to be called by every method that receives content. Fails if the user keeps sending content
    /// without paying for it.
    pub fn count_upload(&mut self, caller: Principal, bytes: usize) -> Result<(), String> {
        let user = self.principal_to_user_mut(caller).ok_or("no user found")?;
        if !user.can_upload(bytes) {
            return Err("daily upload limit reached, please try again tomorrow".into());
        }
        user.change_unpaid_uploads(bytes, 0);
        Ok(())
    }

    /// Has to be called after the user was charged for the content registered with `count_upload`.
    pub fn settle_upload(&mut self, caller: Principal, bytes: usize) {
        if let Some(user) = self.principal_to_user_mut(caller) {
            user.change_unpaid_uploads(0, bytes);
        }
    }

    /// Starts a new post which is too big for a single message.
    pub fn create_draft(
        &mut self,
        caller: Principal,
        body: String,
        realm: Option<RealmId>,
        extension: Option<Blob>,
        timestamp: Time,
    ) -> Result<(), String> {
        let user = self.principal_to_user_mut(caller).ok_or("no user found")?;
        user.draft = None;
        if body.chars().count() > CONFIG.max_post_length
            || realm.as_ref().map(|id| id.len()).unwrap_or_default() > CONFIG.max_realm_name
            || extension.as_ref().map(|e| e.len()).unwrap_or_default() > MAX_DRAFT_EXTENSION_SIZE
        {
            return Err("invalid post content".into());
        }
        user.draft = Some(Draft {
            body,
            realm,
            extension,
            timestamp,
            ..Default::default()
        });
        Ok(())
    }

    /// Adds an image to the started post. The draft gets deleted if anything goes wrong.
    pub fn add_draft_blob(
        &mut self,
        caller: Principal,
        id: String,
        blob: Blob,
    ) -> Result<(), String> {
        let size_of_all_drafts = self
            .users
            .values()
            .filter_map(|user| user.draft.as_ref())
            .map(|draft| draft.size())
            .sum::<usize>();
        let user = self.principal_to_user_mut(caller).ok_or("no user found")?;
        let mut draft = user.draft.take().ok_or("no post data found")?;
        if !post::valid_blob(&id, &blob) {
            return Err("invalid image".into());
        }
        if !draft
            .blobs
            .iter()
            .any(|(existing_id, _)| existing_id == &id)
        {
            if draft.blobs.len() >= Draft::MAX_BLOBS {
                return Err(format!(
                    "a post can't have more than {} images",
                    Draft::MAX_BLOBS
                ));
            }
            if user.credits() < (draft.blobs.len() + 1) as Credits * CONFIG.blob_cost {
                return Err("not enough credits".into());
            }
            if size_of_all_drafts + blob.len() > MAX_SIZE_OF_ALL_DRAFTS {
                return Err("too many uploads right now, please try again later".into());
            }
            draft.blobs.push((id, blob));
        }
        user.draft = Some(draft);
        Ok(())
    }

    pub fn take_draft(&mut self, caller: Principal) -> Option<Draft> {
        self.principal_to_user_mut(caller)?.draft.take()
    }

    fn delete_old_drafts(&mut self, now: Time) {
        for user in self.users.values_mut() {
            if matches!(&user.draft, Some(draft) if draft.timestamp + MAX_DRAFT_AGE < now) {
                user.draft = None;
            }
        }
    }

    /// Clears a user's avatar. The stored picture is erased.
    pub fn remove_avatar(&mut self, caller: Principal) -> Result<(), String> {
        let user = self.principal_to_user_mut(caller).ok_or("user not found")?;
        let avatar = user.avatar.take();
        self.storage.schedule_avatar_erasure(avatar);
        Ok(())
    }

    pub fn charge<T: ToString>(
        &mut self,
        id: UserId,
        amount: Credits,
        log: T,
    ) -> Result<(), String> {
        self.charge_in_realm(id, amount, None, log)
    }

    pub fn charge_in_realm<T: ToString>(
        &mut self,
        id: UserId,
        amount: Credits,
        realm_id: Option<&RealmId>,
        log: T,
    ) -> Result<(), String> {
        if amount < 1 {
            return Err("non-positive amount".into());
        }
        let user = self.users.get_mut(&id).ok_or("no user found")?;
        user.change_credits(amount, CreditsDelta::Minus, log)?;
        self.burned_cycles = self
            .burned_cycles
            .checked_add(amount as i64)
            .ok_or("wrong amount")?;
        if let Some(realm) = realm_id.and_then(|id| self.realms.get_mut(id)) {
            realm.revenue = realm.revenue.checked_add(amount).ok_or("wrong amount")?
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn credit_transfer<T: ToString>(
        &mut self,
        sender_id: UserId,
        receiver_id: UserId,
        amount: Credits,
        fee: Credits,
        destination: Destination,
        log: T,
        notification: Option<String>,
    ) -> Result<(), String> {
        if sender_id == receiver_id {
            return Err("cannot transfer credits to yourself".to_string());
        }
        let sender = self.users.get_mut(&sender_id).expect("no sender found");
        sender.change_credits(
            amount.checked_add(fee).ok_or("wrong credit amount")?,
            CreditsDelta::Minus,
            log.to_string(),
        )?;
        let receiver = self.users.get_mut(&receiver_id).expect("no receiver found");
        self.burned_cycles = self
            .burned_cycles
            .checked_add(fee as i64)
            .ok_or("wrong fee")?;
        let result = match destination {
            Destination::Rewards => {
                receiver.change_rewards(amount as i64, log);
                Ok(())
            }
            Destination::Credits => receiver.change_credits(amount, CreditsDelta::Plus, log),
        };
        if result.is_ok() {
            if let Some(message) = notification {
                receiver.notify(message);
            }
        }
        result
    }

    /// Prepares the state for work after an installation. Fails if the token balances can't be
    /// rebuilt from the ledger; they are left as they were in this case.
    pub fn load(&mut self) -> Result<(), String> {
        assets::load();
        let result = match token::balances_from_ledger(&self.ledger) {
            Ok(balances) => {
                for user in self.users.values_mut() {
                    user.balance = balances
                        .get(&account(user.principal))
                        .copied()
                        .unwrap_or_default();
                    user.cold_balance = user
                        .cold_wallet
                        .and_then(|principal| balances.get(&account(principal)).copied())
                        .unwrap_or_default();
                }
                self.balances = balances;

                // Initialize max holder cache for RBC calculations
                // Must be after balance sync so total_balance() returns correct values
                self.update_max_holder();
                Ok(())
            }
            Err(err) => {
                let message = format!("the token ledger is inconsistent: {}", err);
                self.logger.critical(message.clone());
                Err(message)
            }
        };
        if !self.realms.contains_key(CONFIG.dao_realm) {
            self.realms.insert(
                CONFIG.dao_realm.to_string(),
                Realm {
                    description:
                        "The default DAO realm. Arbiters are added and removed by default."
                            .to_string(),
                    ..Default::default()
                },
            );
        }
        self.last_upgrade = time();
        self.last_hourly_chores = time();
        result
    }

    /// Returns the posts of all realms the user is in, the newest first.
    pub fn realms_posts(
        &self,
        caller: Principal,
        offset: PostId,
    ) -> Box<dyn Iterator<Item = &'_ Post> + '_> {
        match self.principal_to_user(caller) {
            Some(user) => self.posts_of_realms(user.realms.iter().collect::<BTreeSet<_>>(), offset),
            None => Box::new(std::iter::empty()),
        }
    }

    /// Returns the root posts of the realms, the newest first. Every realm has a list of them, so no
    /// other post has to be read, however old they are.
    fn posts_of_realms<'a, 'b>(
        &'a self,
        realm_ids: impl IntoIterator<Item = &'b RealmId>,
        offset: PostId,
    ) -> Box<dyn Iterator<Item = &'a Post> + 'a> {
        let mut ids = realm_ids
            .into_iter()
            .filter_map(|id| self.realms.get(id))
            .flat_map(|realm| realm.posts.iter().copied())
            .filter(|id| offset == 0 || *id <= offset)
            .collect::<Vec<_>>();
        // A post that was moved into a realm is at the end of its list.
        ids.sort_unstable();
        self.load_posts(ids.into_iter().rev(), 0, false)
    }

    /// Returns the posts of the last four weeks that pass the filter, the hottest first. Most realms
    /// are quieter than that, so a realm goes on with its older posts.
    pub fn hot_posts<'a>(
        &'a self,
        realm: Option<RealmId>,
        now: Time,
        filter: impl Fn(&Post) -> bool + 'a,
    ) -> Box<dyn Iterator<Item = &'a Post> + 'a> {
        const MAX_HOT_POSTS: usize = 1000;

        let genesis = now.saturating_sub(4 * WEEK);
        let visible = move |post: &&Post| {
            !matches!(post.extension, Some(Extension::Proposal(_))) && filter(post)
        };
        let mut posts = match &realm {
            Some(id) => self.posts_of_realms([id], 0),
            None => self.last_posts(None, 0, 0, false),
        }
        .peekable();
        let mut hot_posts =
            std::iter::from_fn(|| posts.next_if(|post| post.creation_timestamp() >= genesis))
                .filter(&visible)
                .take(MAX_HOT_POSTS)
                .collect::<Vec<_>>();
        // Most posts have no heat anymore. They need a fixed order too, or the next page repeats
        // some of them and leaves out others.
        hot_posts.sort_by_cached_key(|post| Reverse((post.heat(now), post.id)));
        if realm.is_none() {
            return Box::new(hot_posts.into_iter());
        }
        // The older ones are only read when a page gets to them.
        Box::new(hot_posts.into_iter().chain(posts.filter(visible)))
    }

    pub fn toggle_realm_membership(&mut self, principal: Principal, name: String) -> bool {
        let user_id = match self.principal_to_user(principal) {
            Some(user) => user.id,
            _ => return false,
        };

        let Some(user) = self.users.get_mut(&user_id) else {
            return false;
        };

        let Some(realm) = self.realms.get_mut(&name) else {
            return false;
        };

        if user.realms.contains(&name) {
            user.realms.retain(|realm| realm != &name);
            realm.num_members -= 1;
            return false;
        }

        realm.num_members += 1;
        user.realms.push(name.clone());
        user.filters.realms.remove(&name);
        true
    }

    // ========================================================================
    // Dev role management
    // ========================================================================

    /// Nominate an arbiter for dev status. The nominator's vote counts as
    /// the first approval. If the nominator is the only dev, the nomination
    /// passes immediately (1/1 = 100%).
    pub fn nominate_dev(
        &mut self,
        caller: Principal,
        target_id: UserId,
        now: Time,
    ) -> Result<(), String> {
        let caller_user = self.principal_to_user(caller).ok_or("user not found")?;
        if !caller_user.arbiter || !caller_user.dev {
            return Err("only devs can nominate".into());
        }
        let caller_id = caller_user.id;

        let target = self.users.get(&target_id).ok_or("target user not found")?;
        if !target.arbiter {
            return Err("target must be an arbiter".into());
        }
        if target.dev {
            return Err("target is already a dev".into());
        }
        if self.dev_nominations.contains_key(&target_id) {
            return Err("nomination already pending for this user".into());
        }

        let nomination = DevNomination {
            target: target_id,
            nominated_by: caller_id,
            approved_by: vec![caller_id],
            rejected_by: Vec::new(),
            timestamp: now,
        };

        // Check if this already meets threshold (e.g. sole dev nominates)
        let total_devs = self.users.values().filter(|u| u.dev).count();
        if nomination.approved_by.len() * 100 >= total_devs * 66 {
            if let Some(u) = self.users.get_mut(&target_id) {
                u.dev = true;
                u.notify("You have been granted dev status!");
            }
            self.logger.info(format!(
                "User {} granted dev status (nominated by user {})",
                target_id, caller_id
            ));
        } else {
            self.dev_nominations.insert(target_id, nomination);
            // Notify all devs about the pending nomination
            let target_name = self
                .users
                .get(&target_id)
                .map(|u| u.name.clone())
                .unwrap_or_default();
            let dev_ids: Vec<UserId> = self
                .users
                .values()
                .filter(|u| u.dev && u.id != caller_id)
                .map(|u| u.id)
                .collect();
            for dev_id in dev_ids {
                if let Some(dev) = self.users.get_mut(&dev_id) {
                    dev.notify(format!(
                        "Dev nomination: @{} has been nominated for dev status. Visit their profile to vote.",
                        target_name
                    ));
                }
            }
            self.logger.info(format!(
                "Dev nomination started for user {} by user {}",
                target_id, caller_id
            ));
        }
        Ok(())
    }

    /// Vote on a pending dev nomination. 66% of existing devs must approve.
    pub fn vote_on_dev_nomination(
        &mut self,
        caller: Principal,
        target_id: UserId,
        approve: bool,
    ) -> Result<(), String> {
        let caller_user = self.principal_to_user(caller).ok_or("user not found")?;
        if !caller_user.arbiter || !caller_user.dev {
            return Err("only devs can vote on nominations".into());
        }
        let voter_id = caller_user.id;

        let nomination = self
            .dev_nominations
            .get_mut(&target_id)
            .ok_or("no pending nomination for this user")?;

        if nomination.approved_by.contains(&voter_id) || nomination.rejected_by.contains(&voter_id)
        {
            return Err("already voted on this nomination".into());
        }

        if approve {
            nomination.approved_by.push(voter_id);
        } else {
            nomination.rejected_by.push(voter_id);
        }

        // Votes of users who are not devs anymore don't count
        let users = &self.users;
        let count_devs = |ids: &[UserId]| {
            ids.iter()
                .filter(|id| users.get(id).map(|user| user.dev).unwrap_or_default())
                .count()
        };
        let total_devs = users.values().filter(|u| u.dev).count();
        let approved = count_devs(&nomination.approved_by) * 100 >= total_devs * 66;
        // Rejection: if enough rejections make approval impossible
        let max_possible_approvals = total_devs.saturating_sub(count_devs(&nomination.rejected_by));
        let rejected = max_possible_approvals * 100 < total_devs * 66;

        if approved {
            let nom = self.dev_nominations.remove(&target_id);
            if let Some(u) = self.users.get_mut(&target_id) {
                u.dev = true;
                u.notify("You have been granted dev status!");
            }
            self.logger.info(format!(
                "User {} granted dev status by vote ({} approvals)",
                target_id,
                nom.map(|n| n.approved_by.len()).unwrap_or(0)
            ));
        } else if rejected {
            self.dev_nominations.remove(&target_id);
            self.logger
                .info(format!("Dev nomination for user {} rejected", target_id));
        }

        Ok(())
    }

    /// User 0 can unilaterally revoke any dev (except themselves).
    pub fn revoke_dev(&mut self, caller: Principal, target_id: UserId) -> Result<(), String> {
        let caller_user = self.principal_to_user(caller).ok_or("user not found")?;
        if caller_user.id != 0 {
            return Err("only user 0 can revoke dev status".into());
        }
        if target_id == 0 {
            return Err("cannot revoke user 0's dev status".into());
        }
        let target = self.users.get_mut(&target_id).ok_or("user not found")?;
        if !target.dev {
            return Err("user is not a dev".into());
        }
        target.dev = false;
        self.dev_nominations.remove(&target_id);
        self.logger
            .info(format!("User 0 revoked dev status from user {}", target_id));
        Ok(())
    }

    pub fn check_new_realm_controller(
        &self,
        realm_id: &RealmId,
        user_id: UserId,
    ) -> Result<(), String> {
        if !self.users.contains_key(&user_id) {
            return Err("user not found".into());
        }
        if realm_id == CONFIG.dao_realm {
            return Err("this realm is controlled by arbiters".into());
        }
        let realm = self.realms.get(realm_id).ok_or("realm not found")?;
        if realm.controllers.contains(&user_id) {
            return Err("the user already controls this realm".into());
        }
        if realm.controllers.len() >= MAX_REALM_CONTROLLERS {
            return Err("too many controllers".into());
        }
        Ok(())
    }

    pub fn add_realm_controller(
        &mut self,
        realm_id: &RealmId,
        user_id: UserId,
    ) -> Result<(), String> {
        self.check_new_realm_controller(realm_id, user_id)?;
        if let Some(realm) = self.realms.get_mut(realm_id) {
            realm.controllers.insert(user_id);
        }
        if let Some(user) = self.users.get_mut(&user_id) {
            user.controlled_realms.insert(realm_id.clone());
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn edit_realm(
        &mut self,
        principal: Principal,
        name: String,
        realm: Realm,
    ) -> Result<(), String> {
        // Validate realm fields first
        realm.validate()?;

        // Proposals are created in this realm, so nobody can be allowed to change its rules.
        if name == CONFIG.dao_realm {
            return Err("the settings of this realm can't be changed".into());
        }

        let Realm {
            logo,
            label_color,
            theme,
            description,
            controllers,
            whitelist,
            filter,
            cleanup_penalty,
            adult_content,
            ..
        } = realm;
        let user = self.principal_to_user(principal).ok_or("no user found")?;
        let user_id = user.id;
        let user_name = user.name.clone();
        let controllers_exist = controllers.iter().all(|id| self.users.contains_key(id));
        let realm = self.realms.get_mut(&name).ok_or("no realm found")?;
        if !realm.controllers.contains(&user_id) {
            return Err("not authorized".into());
        }
        if controllers.is_empty() {
            return Err("no controllers specified".into());
        }
        if !controllers_exist {
            return Err("controller not found".into());
        }
        if !logo.is_empty() {
            realm.logo = logo;
        }
        let description_change = realm.description != description;
        realm.description = description;
        if realm.controllers != controllers {
            self.logger.info(format!(
                "Realm /{} controller list was changed from {:?} to {:?}",
                name, realm.controllers, controllers
            ));
            // Sync controlled_realms: remove realm from old controllers
            for user_id in &realm.controllers {
                if let Some(controller) = self.users.get_mut(user_id) {
                    controller.controlled_realms.remove(&name);
                }
            }
            // Sync controlled_realms: add realm to new controllers
            for user_id in &controllers {
                if let Some(controller) = self.users.get_mut(user_id) {
                    controller.controlled_realms.insert(name.clone());
                }
            }
        }
        realm.controllers = controllers;
        realm.label_color = label_color;
        realm.theme = theme;
        realm.whitelist = whitelist;
        realm.filter = filter;
        realm.cleanup_penalty = CONFIG.max_realm_cleanup_penalty.min(cleanup_penalty);
        realm.last_setting_update = time();
        realm.adult_content = adult_content;
        if description_change {
            self.notify_with_filter(
                &|user| user.realms.contains(&name),
                format!(
                    "@{} changed the description of the realm /{}! ",
                    user_name, name
                ) + "Please read the new description to avoid potential penalties for rules violation!",
            );
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_realm(
        &mut self,
        principal: Principal,
        name: String,
        realm: Realm,
    ) -> Result<(), String> {
        // Validate realm fields first
        realm.validate()?;

        // The realm comes from the client: only pick the user-editable settings and never trust
        // internal fields like revenue, posts or counters.
        let Realm {
            logo,
            label_color,
            theme,
            description,
            controllers,
            whitelist,
            filter,
            cleanup_penalty,
            adult_content,
            ..
        } = realm;
        if controllers.is_empty() {
            return Err("no controllers specified".into());
        }

        if name.len() > CONFIG.max_realm_name {
            return Err("realm name too long".into());
        }

        if name
            .chars()
            .any(|c| !char::is_alphanumeric(c) && c != '_' && c != '-')
        {
            return Err("realm name should be an alpha-numeric string".into());
        }

        if name.chars().all(|c| char::is_ascii_digit(&c)) {
            return Err("realm name should have at least on character".into());
        }

        if CONFIG.name.to_lowercase() == name.to_lowercase()
            || self.realms.contains_key(&name)
            || CONFIG.dao_realm.to_lowercase() == name.to_lowercase()
        {
            return Err("realm name taken".into());
        }

        let user = self.principal_to_user(principal).ok_or("no user found")?;
        let user_id = user.id;
        let user_name = user.name.clone();

        if !controllers.contains(&user_id) {
            return Err("the realm creator must be a controller".into());
        }
        if controllers.iter().any(|id| !self.users.contains_key(id)) {
            return Err("controller not found".into());
        }

        self.charge(user_id, CONFIG.realm_cost, format!("new realm /{}", name))
            .map_err(|err| {
                format!(
                    "couldn't charge {} credits for realm creation: {}",
                    CONFIG.realm_cost, err
                )
            })?;

        let realm = Realm {
            logo,
            label_color,
            theme,
            description,
            controllers,
            whitelist,
            filter,
            cleanup_penalty: CONFIG.max_realm_cleanup_penalty.min(cleanup_penalty),
            adult_content,
            last_update: time(),
            created: time(),
            ..Default::default()
        };

        // Sync controlled_realms: add realm to all controllers
        for user_id in &realm.controllers {
            if let Some(controller) = self.users.get_mut(user_id) {
                controller.controlled_realms.insert(name.clone());
            }
        }

        self.realms.insert(name.clone(), realm);

        self.logger.info(format!(
            "@{} created realm [{1}](/#/realm/{1}) 🎭",
            user_name, name
        ));

        Ok(())
    }

    pub fn tip(
        &mut self,
        principal: Principal,
        post_id: PostId,
        amount: u64,
    ) -> Result<(), String> {
        // Empty token transfers succeed without any fee, so they can't be used as a tip.
        if amount < CONFIG.minimal_tip {
            return Err(format!(
                "a tip needs at least {} {}",
                display_tokens(CONFIG.minimal_tip, CONFIG.token_decimals as u32),
                CONFIG.token_symbol
            ));
        }
        let tipper = self.principal_to_user(principal).ok_or("no user found")?;
        let tipper_id = tipper.id;
        let tipper_name = tipper.name.clone();
        let author_id = Post::get(self, &post_id).ok_or("post not found")?.user;
        let author = self.users.get(&author_id).ok_or("no user found")?;
        token::transfer(
            self,
            time(),
            principal,
            TransferArgs {
                from_subaccount: None,
                to: account(author.principal),
                fee: Some(1), // special tipping fee
                amount: amount as u128,
                memo: None,
                created_at_time: None,
            },
        )
        .map_err(|err| err.to_string())?;
        Post::mutate(self, &post_id, |post| {
            post.tips.push((tipper_id, amount));
            Ok(())
        })?;
        self.users
            .get_mut(&author_id)
            .expect("user not found")
            .notify_about_post(
                format!(
                    "@{} tipped you with `{}` {} for your post",
                    tipper_name,
                    display_tokens(amount, CONFIG.token_decimals as u32),
                    CONFIG.token_symbol
                ),
                post_id,
            );
        Ok(())
    }

    fn new_user(
        &mut self,
        principal: Principal,
        timestamp: u64,
        name: String,
        credits: Option<Credits>,
    ) -> Result<UserId, String> {
        if principal == Principal::anonymous() {
            return Err("invalid principal".into());
        }
        if self.principals.contains_key(&principal) {
            return Err("another user assigned to the same principal".into());
        }
        let id = self.new_user_id();
        let mut user = User::new(principal, id, timestamp, name);
        // Everyone can receive tokens before they join.
        user.balance = self
            .balances
            .get(&account(principal))
            .copied()
            .unwrap_or_default();
        user.notify(format!("**Welcome!** 😎 Use #{} as your personal blog, micro-blog or a photo blog. Use #hashtags to connect with others. Make sure you understand [how {0} works](/#/whitepaper). And finally, [say hello](#/new) and start earning rewards!", CONFIG.name));
        if let Some(credits) = credits {
            user.change_credits(credits, CreditsDelta::Plus, "topped up by an invite")
                .expect("couldn't add credits when creating a new user");
        }
        self.principals.insert(principal, user.id);
        self.users.insert(user.id, user);
        Ok(id)
    }

    #[cfg(feature = "dev")]
    pub fn new_test_user(
        &mut self,
        principal: Principal,
        timestamp: u64,
        name: String,
        credits: Option<Credits>,
    ) -> Result<UserId, String> {
        self.new_user(principal, timestamp, name, credits)
    }

    pub async fn create_user(
        principal: Principal,
        name: String,
        invite: Option<String>,
    ) -> Result<(), String> {
        let invited = mutate(|state| {
            state.validate_username(&name)?;
            if let Some(user) = state.principal_to_user(principal) {
                return Err(format!("principal already assigned to user @{}", user.name));
            }
            match invite {
                Some(code) if state.invites.contains_key(&code) => state
                    .use_invite(principal, name.clone(), &code, time())
                    .map(|_| true),
                _ => Ok(false),
            }
        })?;

        if invited {
            return Ok(());
        }

        if !State::mint_credits(principal, 0).await?.paid {
            return Err("payment missing or the invite is invalid".to_string());
        }

        mutate(|state| {
            // Someone else could have taken the name while we were waiting for the ledger. The
            // payment is not lost in this case, so the user can try again with another name.
            state.validate_username(&name)?;
            state.new_user(principal, time(), name, None)?;
            state.redeem_payment(principal)
        })
    }

    /// Returns all open invites of the user with their credits and the expiration time.
    pub fn invites(&self, principal: Principal) -> Vec<(String, Credits, Option<Time>)> {
        self.principal_to_user(principal)
            .map(|user| {
                self.invites
                    .iter()
                    .filter(|(_, (user_id, _))| user_id == &user.id)
                    .map(|(code, (_, credits))| {
                        let details = self.invite_details.get(code);
                        (
                            code.clone(),
                            *credits,
                            details.map(|details| details.expiration()),
                        )
                    })
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default()
    }

    pub fn valid_invite(&self, code: &str, now: Time) -> bool {
        self.invites.contains_key(code)
            && self
                .invite_details
                .get(code)
                .map(|details| now < details.expiration())
                .unwrap_or(true)
    }

    /// Creates the account of an invited user. The invite stays valid if this fails.
    fn use_invite(
        &mut self,
        principal: Principal,
        name: String,
        code: &str,
        now: Time,
    ) -> Result<(), String> {
        if !self.valid_invite(code, now) {
            return Err("this invite has expired".into());
        }
        let (inviter_id, credits) = self.invites.get(code).copied().ok_or("invalid invite")?;
        let inviter = self.users.get(&inviter_id).ok_or("no user found")?;
        let prepaid = self
            .invite_details
            .get(code)
            .map(|details| details.prepaid)
            .unwrap_or_default();

        let user_id = if prepaid {
            self.new_user(principal, now, name.clone(), Some(credits))?
        } else {
            if inviter.credits() <= credits {
                return Err("inviter has not enough credits".into());
            }
            let user_id = self.new_user(principal, now, name.clone(), None)?;
            self.credit_transfer(
                inviter_id,
                user_id,
                credits,
                0,
                Destination::Credits,
                "claimed by invited user",
                None,
            )
            .unwrap_or_else(|err| panic!("couldn't use the invite: {}", err));
            user_id
        };

        self.invites.remove(code);
        self.invite_details.remove(code);
        if let Some(user) = self.users.get_mut(&user_id) {
            user.invited_by = Some(inviter_id);
        }
        if let Some(inviter) = self.users.get_mut(&inviter_id) {
            inviter.notify(format!(
                "Your invite was used by @{}! Thanks for helping #{} grow!",
                name, CONFIG.name
            ));
        }
        Ok(())
    }

    /// Checks if the user can create an invite and returns their id.
    fn check_new_invite(
        &self,
        principal: Principal,
        credits: Credits,
        now: Time,
    ) -> Result<UserId, String> {
        let user = self.principal_to_user(principal).ok_or("no user found")?;
        user.check_probation(now, "invite others")?;
        if credits < CONFIG.min_credits_for_inviting {
            return Err(format!(
                "smallest invite must contain {} credits",
                CONFIG.min_credits_for_inviting
            ));
        }
        if user.credits() < credits {
            return Err("not enough credits".into());
        }
        // Used invites are deleted, so we count the people who joined.
        let open_invites = self
            .invites
            .iter()
            .filter(|(code, (user_id, _))| {
                *user_id == user.id
                    && self
                        .invite_details
                        .get(*code)
                        .map(|details| details.prepaid && details.timestamp + WEEK > now)
                        .unwrap_or_default()
            })
            .count();
        let invited_users = self
            .users
            .values()
            .filter(|other| other.invited_by == Some(user.id) && other.timestamp + WEEK > now)
            .count();
        if open_invites + invited_users >= CONFIG.max_invites_per_week {
            return Err(format!(
                "you can only invite {} people per week",
                CONFIG.max_invites_per_week
            ));
        }
        Ok(user.id)
    }

    pub async fn create_invite(principal: Principal, credits: Credits) -> Result<(), String> {
        read(|state| {
            state.accepts_new_calls()?;
            state.check_new_invite(principal, credits, time())
        })?;
        // Nobody should be able to guess the codes of other people.
        let random_bytes = canisters::random_bytes().await?;
        mutate(|state| state.add_invite(principal, credits, &random_bytes, time()))
    }

    /// Creates an invite and takes its credits from the user's balance.
    fn add_invite(
        &mut self,
        principal: Principal,
        credits: Credits,
        random_bytes: &[u8],
        now: Time,
    ) -> Result<(), String> {
        let user_id = self.check_new_invite(principal, credits, now)?;
        let code = hex::encode(random_bytes.get(..8).ok_or("not enough random bytes")?);
        self.users
            .get_mut(&user_id)
            .ok_or("no user found")?
            .change_credits(credits, CreditsDelta::Minus, "set aside for an invite")?;
        self.invites.insert(code.clone(), (user_id, credits));
        self.invite_details.insert(
            code,
            InviteDetails {
                timestamp: now,
                prepaid: true,
            },
        );
        Ok(())
    }

    /// Removes all invites that nobody used in time and returns their credits.
    fn remove_expired_invites(&mut self, now: Time) {
        let mut expired_invites: BTreeMap<UserId, (usize, Credits)> = Default::default();
        for (code, (user_id, credits)) in std::mem::take(&mut self.invites) {
            // We don't know when the invites of older versions were created.
            let details = self
                .invite_details
                .entry(code.clone())
                .or_insert(InviteDetails {
                    timestamp: now,
                    prepaid: false,
                });
            if now < details.expiration() {
                self.invites.insert(code, (user_id, credits));
                continue;
            }
            let (count, refund) = expired_invites.entry(user_id).or_default();
            *count += 1;
            if details.prepaid {
                *refund += credits;
            }
            self.invite_details.remove(&code);
        }

        for (user_id, (count, refund)) in expired_invites {
            let Some(user) = self.users.get_mut(&user_id) else {
                continue;
            };
            let mut message = format!(
                "{} of your invites expired because nobody used them within {} days.",
                count, CONFIG.invite_expiration_days
            );
            if refund > 0 {
                match user.change_credits(
                    refund,
                    CreditsDelta::Plus,
                    "returned from unused invites",
                ) {
                    Ok(()) => message.push_str(&format!(" You got back `{}` credits.", refund)),
                    Err(err) => self.logger.error(format!(
                        "couldn't return `{}` credits to @{}: {}",
                        refund, user.name, err
                    )),
                }
            }
            user.notify(message);
        }
    }

    fn critical<T: ToString>(&mut self, message: T) {
        self.logger.critical(message.to_string());
        self.users.values_mut().for_each(|user| {
            user.notify(format!("CRITICAL SYSTEM ERROR: {}", message.to_string()))
        });
    }

    fn notify_with_predicate<T: AsRef<str>>(
        &mut self,
        filter: &dyn Fn(&User) -> bool,
        message: T,
        predicate: Predicate,
    ) {
        self.users
            .values_mut()
            .filter(|u| filter(u))
            .for_each(|u| u.notify_with_params(&message, Some(predicate.clone())));
    }

    fn notify_with_filter<T: AsRef<str>>(&mut self, filter: &dyn Fn(&User) -> bool, message: T) {
        self.users
            .values_mut()
            .filter(|u| filter(u))
            .for_each(|u| u.notify_with_params(&message, None))
    }

    pub fn denotify_users(&mut self, filter: &dyn Fn(&User) -> bool) {
        let mut notifications = Vec::new();
        for user in self.users.values().filter(|u| filter(u)) {
            for (id, (notification, read_status)) in user.notifications.iter() {
                if *read_status {
                    continue;
                }
                if let Notification::Conditional(_, predicate) = notification {
                    let current_status = match predicate {
                        Predicate::UserReportOpen(user_id) => self
                            .users
                            .get(user_id)
                            .and_then(|p| p.report.as_ref().map(|r| r.closed))
                            .unwrap_or_default(),
                        Predicate::ReportOpen(post_id) => Post::get(self, post_id)
                            .and_then(|p| p.report.as_ref().map(|r| r.closed))
                            .unwrap_or_default(),
                        Predicate::Proposal(post_id) => self
                            .proposals
                            .iter()
                            .find(|p| p.post_id == *post_id)
                            .map(|p| p.status != Status::Open)
                            .unwrap_or_default(),
                    };
                    if current_status != *read_status {
                        notifications.push((user.id, *id, current_status));
                    }
                }
            }
        }

        for (user_id, notification_id, new_read_status) in notifications {
            if let Some((_, read_status)) = self
                .users
                .get_mut(&user_id)
                .and_then(|user| user.notifications.get_mut(&notification_id))
            {
                *read_status = new_read_status;
            }
        }
    }

    /// Leaves one log entry when a canister is low on cycles again within a day after its last
    /// top-up. It has to wait then, see `canisters::REFILL_INTERVAL`.
    fn log_postponed_refill(canister_id: Principal) {
        if canisters::first_postponed_refill(canister_id) {
            mutate(|state| {
                state.logger.warn(format!(
                    "Canister `{}` is low on cycles again less than a day after its last top-up: the next top-up has to wait.",
                    canister_id
                ))
            })
        }
    }

    async fn top_up() {
        let children = read(|state| state.storage.buckets.keys().cloned().collect::<Vec<_>>());

        // top up the main canister
        let balance = canister_balance();
        let target_balance = CONFIG.main_canister_min_cycle_balance
            + children.len() as u64 * CONFIG.child_canister_min_cycle_balance;
        if balance < target_balance {
            let xdrs = target_balance / ICP_CYCLES_PER_XDR;
            let (id, now) = (api::id(), time());
            let purchase_allowed = canisters::refill_allowed(id, now);
            // A payment of the last day that the cycles minting canister didn't confirm is not
            // repeated: we ask again for the cycles it paid for.
            let unconfirmed_payment =
                canisters::unconfirmed_cycle_payment().filter(|_| !purchase_allowed);
            let result = if let Some(block_index) = unconfirmed_payment {
                Some(invoices::convert_to_cycles(id, block_index).await)
            } else if purchase_allowed {
                Some(match invoices::pay_for_cycles(&id, xdrs).await {
                    Ok(block_index) => {
                        canisters::note_refill(id, now);
                        canisters::set_unconfirmed_cycle_payment(Some(block_index));
                        // Subtract weekly burned credits to reduce the revenue. The ICP has left the
                        // treasury at this point, even if the next call fails.
                        mutate(|state| state.spend(xdrs * 1000, "canister top up"));
                        invoices::convert_to_cycles(id, block_index).await
                    }
                    Err(err) => Err(err),
                })
            } else {
                State::log_postponed_refill(id);
                None
            };
            match result {
                Some(Err(err)) => mutate(|state| {
                    state.critical(format!(
                    "FAILED TO TOP UP THE MAIN CANISTER — {}'S FUNCTIONALITY IS ENDANGERED: {:?}",
                    CONFIG.name.to_uppercase(),
                    err
                ))
                }),
                Some(Ok(_credits)) => {
                    canisters::set_unconfirmed_cycle_payment(None);
                    mutate(|state| {
                        state.logger.debug(format!(
                        "The main canister was topped up with credits (balance was `{}`, now `{}`).",
                        balance,
                        canister_balance()
                    ))
                    })
                }
                None => {}
            }
        }

        // top up all children canisters
        let mut topped_up = Vec::new();
        for canister_id in children {
            match canisters::top_up(canister_id, CONFIG.child_canister_min_cycle_balance, true)
                .await
            {
                Ok(canisters::TopUp::Done) => topped_up.push(canister_id),
                Ok(canisters::TopUp::Postponed) => State::log_postponed_refill(canister_id),
                Ok(canisters::TopUp::NotNeeded) => {}
                Err(err) => mutate(|state| state.critical(err)),
            }
        }

        #[cfg(not(feature = "dev"))]
        if let Ok(alps_id) = Principal::from_text(canisters::ALPS_CANISTER_ID) {
            match canisters::top_up(alps_id, CONFIG.alps_min_cycle_balance, false).await {
                Ok(canisters::TopUp::Done) => topped_up.push(alps_id),
                Ok(canisters::TopUp::Postponed) => State::log_postponed_refill(alps_id),
                Ok(canisters::TopUp::NotNeeded) => {}
                Err(err) => {
                    mutate(|state| state.logger.error(format!("ALPS top-up failed: {}", err)))
                }
            }
        }

        // The canister that hands notifications to members' devices, where there is one. It is
        // not controlled from here, so it is asked for its balance itself, like ALPS.
        if let Some(sender) = push::sender() {
            match canisters::top_up(sender, CONFIG.push_sender_min_cycle_balance, false).await {
                Ok(canisters::TopUp::Done) => topped_up.push(sender),
                Ok(canisters::TopUp::Postponed) => State::log_postponed_refill(sender),
                Ok(canisters::TopUp::NotNeeded) => {}
                Err(err) => mutate(|state| {
                    state
                        .logger
                        .error(format!("Notification sender top-up failed: {}", err))
                }),
            }
        }

        if !topped_up.is_empty() {
            mutate(|state| {
                state.logger.debug(format!(
                    "Topped up canisters: {:?}.",
                    topped_up
                        .into_iter()
                        .map(|p| p.to_string())
                        .collect::<Vec<_>>()
                ))
            })
        }
    }

    pub fn collect_revenue(&self, now: u64, e8s_for_one_xdr: u64) -> HashMap<UserId, u64> {
        let burned_credits = self.burned_cycles;
        if burned_credits <= 0 {
            return Default::default();
        }
        // Filter to only non-controversial active users for revenue distribution
        // Controversial users are excluded from passive income
        let eligible_users: Vec<(UserId, Token)> = self
            .users
            .values()
            .filter(|user| {
                user.active_within_weeks(now, CONFIG.voting_power_activity_weeks)
                    && !user.controversial()
            })
            .map(|user| (user.id, user.total_balance()))
            .collect();
        let supply_of_eligible_users: Token = eligible_users.iter().map(|(_, b)| b).sum();
        if supply_of_eligible_users == 0 {
            return Default::default();
        }
        eligible_users
            .into_iter()
            .map(|(user_id, balance)| {
                let revenue_share =
                    burned_credits as f64 * balance as f64 / supply_of_eligible_users as f64;
                let e8s =
                    (revenue_share / CONFIG.credits_per_xdr as f64 * e8s_for_one_xdr as f64) as u64;
                (user_id, e8s)
            })
            .collect()
    }

    pub fn minting_ratio(&self) -> u64 {
        let circulating_supply: Token = self.balances.values().sum();
        let factor = (circulating_supply as f64 / CONFIG.maximum_supply as f64 * 10.0) as u64;
        1 << factor
    }

    /// Updates the cached max holder balance for RBC calculations
    /// Excludes users 0 and 2 (founders with vesting tokens)
    pub fn update_max_holder(&mut self) {
        self.max_holder_tokens = self
            .users
            .iter()
            .filter(|(id, _)| **id != 0 && **id != 2)
            .map(|(_, user)| user.total_balance())
            .max()
            .unwrap_or(0);
    }

    pub fn tokens_to_mint(&self) -> BTreeMap<UserId, Token> {
        let num_active_users = self
            .users
            .values()
            .filter(|user| user.active_within_weeks(time(), 1) && !user.on_probation(time()))
            .count();
        let user_shares = ((num_active_users as f32
            * (CONFIG.active_user_share_for_minting_promille as f32 / 1000.0))
            as u64)
            .clamp(1, 100);
        let boostraping_mode =
            self.balances.values().sum::<Token>() < CONFIG.boostrapping_threshold_tokens;
        let mut tokens_to_mint: BTreeMap<UserId, Token> = Default::default();

        for (user_id, tokens) in self
            .users
            .values()
            .flat_map(|user| user.mintable_tokens(self, user_shares, boostraping_mode))
            .filter(|(_, balance)| *balance > 0)
        {
            tokens_to_mint
                .entry(user_id)
                .and_modify(|balance| *balance += tokens)
                .or_insert(tokens);
        }

        tokens_to_mint
    }

    pub fn mint(&mut self) {
        let circulating_supply: Token = self.balances.values().sum();
        if circulating_supply >= CONFIG.maximum_supply {
            return;
        }

        let tokens_to_mint = self.tokens_to_mint();

        let mut minted_tokens = 0;
        let ratio = self.minting_ratio();
        let mut summary = Summary {
            title: "Token minting report".into(),
            description: Default::default(),
            items: Vec::default(),
        };

        let total_tokens_to_mint: u64 = tokens_to_mint.values().sum();

        if ratio > 1
            && total_tokens_to_mint * 100 / circulating_supply > CONFIG.minting_threshold_percentage
        {
            self.logger.warn(format!(
                "Skipping minting: `{}` tokens exceed the configured threshold of `{}`% of existing supply.",
                total_tokens_to_mint, CONFIG.minting_threshold_percentage
            ));
            return;
        }

        let mut items = Vec::default();
        for (user_id, tokens) in tokens_to_mint {
            // This is a circuit breaker to avoid unforeseen side-effects due to hacks or bugs.
            if ratio > 1
                && tokens * 100 / circulating_supply
                    > CONFIG.individual_minting_threshold_percentage
            {
                self.logger.warn(format!(
                    "Minting skipped: `{}` tokens for user_id=`{}` exceed the configured threshold of `{}`% of existing supply.",
                    tokens, user_id, CONFIG.individual_minting_threshold_percentage
                ));
                continue;
            }

            let base = token::base();
            if let Some(user) = self.users.get_mut(&user_id) {
                let minted_fractional = tokens as f64 / base as f64;
                user.notify(format!(
                    "{} minted `{}` ${} tokens for you! 💎",
                    CONFIG.name, minted_fractional, CONFIG.token_symbol,
                ));
                items.push((tokens, minted_fractional, user.name.clone()));
                let acc = account(user.principal);
                crate::token::mint(self, acc, tokens);
                minted_tokens += tokens / base;
            }
        }

        items.sort_unstable_by_key(|(minted, _, _)| Reverse(*minted));
        for (_, minted, name) in &items {
            summary.items.push(format!("`{}` to @{}", minted, name));
        }

        // Mint team tokens
        for (user_id, user_name, user_principal, user_balance) in [0, 2]
            .iter()
            .filter_map(|id| {
                self.users.get(id).map(|user| {
                    (
                        user.id,
                        user.name.clone(),
                        user.principal,
                        user.total_balance(),
                    )
                })
            })
            .collect::<Vec<_>>()
        {
            let acc = account(user_principal);
            let total_balance = user_balance;
            let vested = match self.team_tokens.get_mut(&user_id) {
                Some(balance) if *balance > 0 => {
                    // 1% of circulating supply is vesting.
                    let vested = (circulating_supply / 100).min(*balance);
                    // We use 8% because 1% will vest and we want to stay below 9%.
                    let cap = (circulating_supply * 8) / 100;
                    // Vesting is allowed if the total voting power of the team member stays below
                    // 9% of the current supply, or if 2/3 of total supply is minted.
                    if total_balance <= cap || circulating_supply * 3 > CONFIG.maximum_supply * 2 {
                        *balance = balance.saturating_sub(vested);
                        Some((vested, *balance))
                    } else {
                        None
                    }
                }
                _ => None,
            };
            if let Some((vested, remaining_balance)) = vested {
                crate::token::mint(self, acc, vested);
                self.logger.info(format!(
                    "Minted `{}` team tokens for @{} (still vesting: `{}`).",
                    vested / 100,
                    user_name,
                    remaining_balance / 100
                ));
            }
        }

        if summary.items.is_empty() {
            self.logger.info("no tokens were minted".to_string());
        } else {
            summary.description = format!(
                "{} minted `{}` ${} tokens 💎 from the earned reward at the ratio `{}:1`",
                CONFIG.name, minted_tokens, CONFIG.token_symbol, ratio
            );
            self.distribution_reports.push(summary);
            for user in self.users.values_mut() {
                user.karma_donations.clear();
            }

            // Notify ALPS to burn offsetting tokens
            #[cfg(target_arch = "wasm32")]
            if minted_tokens > 0 {
                let minted_with_decimals = minted_tokens * token::base();
                ic_cdk::spawn(async move {
                    canisters::notify_alps_of_mint(minted_with_decimals).await;
                });
            }
        }
    }

    /// Computes the weekly payout without changing anything.
    fn plan_payout(&self, now: Time) -> Payout {
        let e8s_for_one_xdr = self.e8s_for_one_xdr;
        let revenue = self.collect_revenue(now, e8s_for_one_xdr);
        let shares = self
            .users
            .values()
            .map(|user| {
                let rewards = user.rewards().max(0) as Credits;
                PayoutShare {
                    user_id: user.id,
                    rewards,
                    rewards_e8s: (rewards as f64 / CONFIG.credits_per_xdr as f64
                        * e8s_for_one_xdr as f64) as u64,
                    revenue_e8s: revenue.get(&user.id).copied().unwrap_or_default(),
                }
            })
            .filter(|share| share.rewards_e8s + share.revenue_e8s > 0)
            .collect();
        Payout {
            shares,
            revenue: if revenue.values().any(|e8s| *e8s > 0) {
                self.burned_cycles
            } else {
                0
            },
        }
    }

    /// Returns the weekly payout, if there is one and the treasury can afford it.
    fn affordable_payout(&mut self, now: Time, treasury_balance: u64) -> Option<Payout> {
        let payout = self.plan_payout(now);
        if payout.total() == 0 {
            self.logger.info("No payouts to distribute...");
            return None;
        }
        // We stop distributions if the treasury balance falls below the minimum balance.
        let minimal_treasury_balance = CONFIG.min_treasury_balance_xdrs * self.e8s_for_one_xdr;
        if treasury_balance < payout.total() + invoices::fee().e8s()
            || treasury_balance < minimal_treasury_balance
        {
            self.logger.info(
                "Treasury balance is too low; skipping the payouts. All rewards and revenues are kept for the next payout.",
            );
            return None;
        }
        Some(payout)
    }

    /// Credits everyone with their share. Must only be called if the ICP are on the account of users.
    fn complete_payout(&mut self, payout: Payout) {
        let mut total_rewards = 0;
        let mut total_revenue = 0;
        let mut items = Vec::default();
        for share in payout.shares {
            let Some(user) = self.users.get_mut(&share.user_id) else {
                continue;
            };
            let e8s = share.rewards_e8s + share.revenue_e8s;
            user.take_paid_rewards(share.rewards);
            user.treasury_e8s = user.treasury_e8s.saturating_add(e8s);
            total_rewards += share.rewards_e8s;
            total_revenue += share.revenue_e8s;
            items.push((e8s, user.name.clone()));
            user.notify(format!(
                "You received `{}` ICP as rewards and `{}` ICP as revenue! 💸",
                display_tokens(share.rewards_e8s, 8),
                display_tokens(share.revenue_e8s, 8)
            ));
        }
        if payout.revenue > 0 {
            self.spend(payout.revenue as Credits, "revenue distribution");
            self.burned_cycles_total += payout.revenue as Credits;
        }
        self.total_rewards_shared += total_rewards;
        self.total_revenue_shared += total_revenue;
        let supply_of_active_users = self.active_voting_power(time());
        let e8s_revenue_per_1k =
            total_revenue / (supply_of_active_users / 1000 / token::base()).max(1);
        self.last_revenues.push_back(e8s_revenue_per_1k);
        while self.last_revenues.len() > 12 {
            self.last_revenues.pop_front();
        }

        items.sort_by_cached_key(|(e8s, _)| Reverse(*e8s));
        self.distribution_reports.push(Summary {
            title: "Rewards report".into(),
            description: format!(
                "Weekly pay out to users: `{}` ICP as rewards and `{}` ICP as revenue.",
                display_tokens(total_rewards, 8),
                display_tokens(total_revenue, 8)
            ),
            items: items
                .into_iter()
                .map(|(e8s, name)| format!("`{}` to @{}", display_tokens(e8s, 8), name))
                .collect(),
        });
    }

    async fn distribute_icp(now: Time) {
        let treasury_balance = match invoices::account_balance(invoices::main_account()).await {
            Ok(balance) => balance.e8s(),
            Err(err) => {
                mutate(|state| {
                    state.logger.warn(format!(
                        "couldn't fetch the balance of main account: {}",
                        err
                    ));
                });
                return;
            }
        };
        let Some(payout) = mutate(|state| state.affordable_payout(now, treasury_balance)) else {
            return;
        };

        // Move the ICP first. If this fails, nobody gets a balance that can't be withdrawn and
        // all rewards stay where they are.
        let result = canisters::icrc_transfer(
            MAINNET_LEDGER_CANISTER_ID,
            None,
            Account {
                owner: id(),
                subaccount: Some(USER_ICP_SUBACCOUNT.to_vec()),
            },
            payout.total() as u128,
        )
        .await;
        mutate(|state| match result {
            Ok(_) => state.complete_payout(payout),
            Err(err) => state.logger.error(format!(
                "user ICPs couldn't be transferred from the treasury, skipping the payouts: {err}"
            )),
        });
        // The ICP are gone already, so a problem in the next routines must not undo the payouts.
        canisters::commit().await;
    }

    fn conclude_polls(&mut self, now: u64) {
        for post_id in self.pending_polls.clone() {
            match Post::conclude_poll(self, &post_id, now) {
                // The poll didn't end yet.
                Ok(false) => {}
                // The poll has ended, so it can be removed from pending ones.
                _ => {
                    self.pending_polls.remove(&post_id);
                }
            };
        }
    }

    pub fn compute_tag_subscribers(&mut self, now: Time) {
        self.tag_subscribers.clear();
        for user in self
            .users
            .values_mut()
            .filter(|user| user.active_within_weeks(now, 1))
        {
            for tag in user.feeds.iter().flatten() {
                self.tag_subscribers
                    .entry(tag.clone())
                    .and_modify(|subscribers| *subscribers += 1)
                    .or_insert(1);
            }
        }
    }

    async fn daily_chores(now: Time) {
        mutate(|state| {
            state.check_emergency_release(now);

            state.recompute_arbiters(now);

            for user in state.users.values_mut() {
                user.downvotes.retain(|_, timestamp| {
                    *timestamp + CONFIG.downvote_counting_period_days * DAY >= now
                });
            }

            state.compute_tag_subscribers(now);

            state.remove_expired_invites(now);

            // Clean up old transaction deduplication and rate limit records
            token::prune_old_dedup_records(state, now);
            token::prune_old_rate_limit_records(state, now);
        });

        export_token_supply(token::icrc1_total_supply());
    }

    fn archive_cold_data(&mut self) -> Result<(), String> {
        let max_posts_in_heap = 8_000;
        archive_cold_posts(self, max_posts_in_heap)
    }

    pub async fn fetch_xdr_rate() {
        let result = invoices::get_xdr_in_e8s().await;
        mutate(|state| state.take_xdr_rate(result));
    }

    /// Takes over a fresh rate. Without one the last rate stays in use; this is reported once and
    /// not again with every further attempt.
    fn take_xdr_rate(&mut self, result: Result<u64, String>) {
        match result {
            Ok(e8s_for_one_xdr) => {
                self.e8s_for_one_xdr = e8s_for_one_xdr;
                if XDR_RATE_IS_OLD.replace(false) {
                    self.logger.info("The ICP/XDR rate is up to date again.");
                }
            }
            Err(err) => {
                if !XDR_RATE_IS_OLD.replace(true) {
                    self.logger.warn(format!(
                        "The ICP/XDR rate couldn't be refreshed, the last one stays in use: {}",
                        err
                    ));
                }
            }
        }
    }

    pub async fn hourly_chores(now: u64) {
        mutate(|state| {
            if let Err(err) = state.archive_cold_data() {
                state
                    .logger
                    .error(format!("couldn't archive cold data: {:?}", err));
            }

            state.conclude_polls(now);

            // Update max holder cache for RBC calculations
            state.update_max_holder();

            state.delete_old_drafts(now);
        });

        State::fetch_xdr_rate().await;

        State::top_up().await;

        // Usually, there is nothing left to do: this happens right after the deletion of a post.
        storage::Storage::erase_images().await;

        // This comes last, so that a failing proposal can't affect any other routine.
        mutate(|state| state.execute_proposals(now));
        State::install_release_soon();
    }

    /// Reports the chores of the last run that never came to an end. Chores that panic lose their
    /// own log entries, and their timestamp is updated already, so nobody would notice otherwise.
    fn report_unfinished_chores(logger: &mut Logger) {
        for chores in UNFINISHED_CHORES.take() {
            logger.error(format!(
                "The last {chores} chores didn't finish: one of the routines failed and the ones after it were skipped."
            ));
        }
    }

    pub async fn chores(now: u64) {
        // This should always be the first operation executed in the chores routine so
        // that the upgrades are never blocked by a panic in any other routine.
        if mutate(|state| {
            state.execute_pending_emergency_upgrade(false) || state.execute_pending_upgrade(false)
        }) {
            State::install_release_soon();
            return;
        }

        // The previous run is still waiting for an answer from another canister.
        let Ok(_lock) = canisters::lock("chores") else {
            return;
        };

        mutate(|state| State::report_unfinished_chores(&mut state.logger));

        let (last_hourly_chores, last_daily_chores, last_weekly_chores) = read(|state| {
            (
                state.last_hourly_chores,
                state.last_daily_chores,
                state.last_weekly_chores,
            )
        });

        // The timestamps are updated first: if something panics halfway, we must not repeat the parts
        // that are done already, like the minting or the payouts, on every following run. It also must
        // not keep the other routines from running.
        if last_weekly_chores + WEEK < now {
            mutate(|state| state.last_weekly_chores += WEEK);
            UNFINISHED_CHORES.with_borrow_mut(|unfinished| unfinished.push("weekly"));
            canisters::commit().await;
            State::weekly_chores(now).await;
            UNFINISHED_CHORES
                .with_borrow_mut(|unfinished| unfinished.retain(|name| *name != "weekly"));
        }

        if last_daily_chores + DAY < now {
            mutate(|state| state.last_daily_chores += DAY);
            UNFINISHED_CHORES.with_borrow_mut(|unfinished| unfinished.push("daily"));
            canisters::commit().await;
            State::daily_chores(now).await;
            UNFINISHED_CHORES
                .with_borrow_mut(|unfinished| unfinished.retain(|name| *name != "daily"));
        }

        if last_hourly_chores + HOUR < now {
            mutate(|state| state.last_hourly_chores += HOUR);
            UNFINISHED_CHORES.with_borrow_mut(|unfinished| unfinished.push("hourly"));
            canisters::commit().await;
            State::hourly_chores(now).await;
            UNFINISHED_CHORES
                .with_borrow_mut(|unfinished| unfinished.retain(|name| *name != "hourly"));
        }

        // The daily chores could have approved a release.
        State::install_release_soon();
    }

    pub async fn weekly_chores(now: Time) {
        mutate(|state| {
            state.distribution_reports.clear();
            state.distribute_realm_revenue(now);
        });

        mutate(|state| {
            state.minting_mode = true;
            state.mint();
            state.minting_mode = false;
        });
        State::distribute_icp(now).await;
        mutate(|state| {
            for summary in &state.distribution_reports {
                state.logger.info(format!(
                    "{}: {} [[details](#/distribution)]",
                    summary.title, summary.description
                ));
            }
        });

        mutate(|state| {
            state.clean_up(now);
            state.charge_for_inactivity(now);
        });
    }

    fn distribute_realm_revenue(&mut self, now: Time) {
        let mut summary = Summary {
            title: "Realm revenue report".into(),
            description: Default::default(),
            items: Vec::default(),
        };
        let mut total_revenue = 0;
        let mut items = Vec::default();
        for (realm_id, revenue, controllers) in self
            .realms
            .iter_mut()
            .filter(|(id, realm)| id.as_str() != CONFIG.dao_realm && realm.revenue > 0)
            .map(|(id, realm)| {
                (
                    id.clone(),
                    std::mem::take(&mut realm.revenue),
                    realm.controllers.clone(),
                )
            })
            .collect::<Vec<_>>()
        {
            let controllers = controllers
                .into_iter()
                .filter_map(|user_id| self.users.get(&user_id))
                .filter(|user| user.active_within_weeks(now, 1))
                .map(|user| (user.id, user.name.clone()))
                .collect::<Vec<_>>();
            let realm_revenue = revenue * CONFIG.realm_revenue_percentage as u64 / 100;
            let controller_revenue = realm_revenue / controllers.len().max(1) as u64;
            for (id, name) in &controllers {
                self.spend_to_user_rewards(
                    *id,
                    controller_revenue,
                    format!("revenue from realm /{}", realm_id),
                );
                total_revenue += controller_revenue;
                items.push((controller_revenue, realm_id.clone(), name.clone()));
            }
        }

        items.sort_unstable_by_key(|(revenue, _, _)| Reverse(*revenue));
        for (controller_revenue, realm_id, name) in &items {
            summary.items.push(format!(
                "/{}: `{}` credits to @{}",
                realm_id, controller_revenue, name
            ));
        }
        summary.description = format!(
            "`{}` credits of realm revenue paid to active realm controllers",
            total_revenue
        );
        self.distribution_reports.push(summary);
    }

    fn clean_up(&mut self, now: Time) {
        for user in self.users.values_mut() {
            if user.active_within_weeks(now, 1) {
                user.active_weeks += 1;
            } else {
                user.active_weeks = 0;
            }

            // Only deactivate after long-term inactivity (CONFIG.inactivity_duration_weeks)
            if !user.active_within_weeks(now, CONFIG.inactivity_duration_weeks) {
                user.deactivate();
            }

            user.post_reports
                .retain(|_, timestamp| *timestamp + CONFIG.user_report_validity_days * DAY >= now);
        }
        self.accounting.clean_up();
    }

    fn charge_for_inactivity(&mut self, now: u64) {
        let mut inactive_users = 0;
        let mut credits_total = 0;
        // Don't charge below this credit balance
        let inactive_user_balance_threshold = CONFIG.inactivity_penalty * 4;

        // Process ALL inactive users (not just those above threshold)
        for (id, credits) in self
            .users
            .values()
            .filter(|user| !user.active_within_weeks(now, CONFIG.inactivity_duration_weeks))
            .map(|u| (u.id, u.credits()))
            .collect::<Vec<_>>()
        {
            inactive_users += 1;

            // Use saturating_sub to prevent underflow
            let costs = CONFIG
                .inactivity_penalty
                .min(credits.saturating_sub(inactive_user_balance_threshold));

            // Only charge if costs > 0
            if costs > 0 {
                if let Err(err) = self.charge(id, costs, "inactivity penalty".to_string()) {
                    self.logger
                        .warn(format!("Couldn't charge inactivity penalty: {:?}", err));
                } else {
                    credits_total += costs;
                }
            }

            // Also reduce rewards for ALL inactive users. A negative balance is the result of a penalty
            // and has to stay.
            let user = self.users.get_mut(&id).expect("no user found");
            let costs = (CONFIG.inactivity_penalty as i64).min(user.rewards());
            if costs > 0 {
                user.change_rewards(-costs, "inactivity_penalty".to_string());
            }
        }

        self.logger.info(format!(
            "Charged {} inactive users a total of {} credits.",
            inactive_users, credits_total
        ));
    }

    /// The DAO realm is always controlled by the current arbiters and the founders. Nominations of
    /// users who are not arbiters anymore are removed too.
    pub fn update_dao_realm_controllers(&mut self) {
        let users = &self.users;
        self.dev_nominations
            .retain(|id, _| users.get(id).map(|user| user.arbiter).unwrap_or_default());
        let Some(realm) = self.realms.get_mut(CONFIG.dao_realm) else {
            return;
        };
        realm.controllers.clear();
        for user in self.users.values_mut() {
            if user.arbiter || user.id == 0 || user.id == 2 {
                realm.controllers.insert(user.id);
                user.controlled_realms.insert(CONFIG.dao_realm.into());
            } else {
                user.controlled_realms.remove(CONFIG.dao_realm);
            }
        }
    }

    fn recompute_arbiters(&mut self, now: u64) {
        let mut balances = self
            .users
            .values()
            .map(|user| (user.id, user.total_balance()))
            .collect::<Vec<_>>();
        balances.sort_unstable_by_key(|(_, balance)| Reverse(*balance));

        let users = self.users.values_mut().collect::<Vec<_>>();

        let mut arbiter_seats = (users.len() * CONFIG.arbiter_percentage / 100).max(3);
        let top_balances = balances
            .into_iter()
            .take(arbiter_seats)
            .collect::<BTreeMap<_, _>>();
        let mut left_logs = Vec::new();
        let mut joined_logs = Vec::new();

        for u in users {
            // User 0 is a permanent arbiter
            if u.id == 0 {
                u.arbiter = true;
                arbiter_seats = arbiter_seats.saturating_sub(1);
                continue;
            }

            if !u.governance
                || u.frozen()
                || now.saturating_sub(u.timestamp)
                    < WEEK * CONFIG.min_arbiter_account_age_weeks as u64
            {
                if u.arbiter {
                    left_logs.push(format!("@{} (not eligible)", u.name));
                }
                u.arbiter = false;
                u.dev = false;
                continue;
            }
            match (
                u.arbiter,
                u.active_weeks >= CONFIG.min_arbiter_activity_weeks as u32,
                top_balances.is_empty() || top_balances.contains_key(&u.id),
                arbiter_seats,
            ) {
                // User is qualified but no seats left
                (true, true, true, 0) => {
                    u.arbiter = false;
                    if u.id != 0 {
                        u.dev = false;
                    }
                    left_logs.push(format!("@{} (outcompeted)", u.name));
                }
                // A user is qualified and is already an arbiter and seats available
                (true, true, true, _) => {
                    arbiter_seats = arbiter_seats.saturating_sub(1);
                }
                // User is qualified but not enough balance
                (true, true, false, _) => {
                    u.arbiter = false;
                    if u.id != 0 {
                        u.dev = false;
                    }
                    left_logs.push(format!("@{} (balance)", u.name));
                }
                // A user is an arbiter but became inactive
                (true, false, _, _) => {
                    u.arbiter = false;
                    if u.id != 0 {
                        u.dev = false;
                    }
                    left_logs.push(format!("@{} (inactivity)", u.name));
                }
                // A user is not an arbiter, but qualified and there are seats left
                (false, true, true, seats) if seats > 0 => {
                    u.arbiter = true;
                    joined_logs.push(format!("@{}", u.name));
                    arbiter_seats = arbiter_seats.saturating_sub(1);
                    u.notify(format!(
                        "Congratulations! You are a {} arbiter now!",
                        CONFIG.name
                    ));
                }
                _ => {}
            };
        }

        // Even if nobody joined or left, users could have lost the arbiter status since the last
        // election, for example because of a rejected proposal.
        self.update_dao_realm_controllers();

        if joined_logs.is_empty() && left_logs.is_empty() {
            return;
        }

        self.logger.info(format!(
            "Arbiter election ⚔️: {} joined; {} have left; `{}` seats vacant.",
            if joined_logs.is_empty() {
                "no new users".to_string()
            } else {
                joined_logs.join(", ")
            },
            if left_logs.is_empty() {
                "no users".to_string()
            } else {
                left_logs.join(", ")
            },
            arbiter_seats
        ));
    }

    /// Sends all available ICP to the user's wallet. This has to work for every user at any time,
    /// also for those with reports or negative rewards.
    pub async fn withdraw_rewards(principal: Principal) -> Result<(), String> {
        let _lock = canisters::lock(&format!("withdrawal_{}", principal))?;
        let fee = invoices::fee().e8s();
        let (user_id, principal, funds) =
            mutate(|state| state.reserve_icp_for_withdrawal(principal, fee))?;

        if let Err(err) = icrc_transfer(
            MAINNET_LEDGER_CANISTER_ID,
            Some(USER_ICP_SUBACCOUNT.to_vec()),
            account(principal),
            (funds - fee) as u128,
        )
        .await
        {
            mutate(|state| {
                if let Some(user) = state.users.get_mut(&user_id) {
                    user.treasury_e8s += funds
                }
            });
            return Err(err);
        }
        Ok(())
    }

    /// Takes the whole ICP balance from the user, so that it can't be withdrawn twice.
    fn reserve_icp_for_withdrawal(
        &mut self,
        principal: Principal,
        fee: u64,
    ) -> Result<(UserId, Principal, u64), String> {
        let release_pending = self.release_pending();
        if !release_pending {
            self.withdrawals_before_release.clear();
        }
        let user = self
            .principal_to_user_mut(principal)
            .ok_or("no user found")?;
        if user.treasury_e8s <= fee {
            return Err("funds smaller than the fee".into());
        }
        let user_id = user.id;
        // A withdrawal empties the balance, so it can only be repeated if the transfer fails. Don't
        // let these repetitions postpone the installation of a release.
        if release_pending && self.withdrawals_before_release.contains(&user_id) {
            return Err(
                "a new version is being installed, please try again in a few minutes".into(),
            );
        }
        if release_pending {
            self.withdrawals_before_release.insert(user_id);
        }
        let user = self.users.get_mut(&user_id).ok_or("no user found")?;
        Ok((
            user_id,
            user.principal,
            std::mem::take(&mut user.treasury_e8s),
        ))
    }

    // Valid credit amounts: 0 (means 1000), 250, 500, 1000-10000
    const VALID_CREDIT_AMOUNTS: &'static [u64] = &[
        0, 250, 500, 1000, 2000, 3000, 4000, 5000, 6000, 7000, 8000, 9000, 10000,
    ];

    pub async fn mint_credits(principal: Principal, credits: u64) -> Result<Invoice, String> {
        if !Self::VALID_CREDIT_AMOUNTS.contains(&credits) {
            return Err("Invalid credit amount. Valid options: 250, 500, or 1000-10000".into());
        }

        // Two purchases at the same time would use the same payment twice.
        let _lock = canisters::lock(&format!("purchase_{}", principal))?;

        let e8s_for_one_xdr = read(|state| {
            // New users have to pay the full price for their account.
            if (1..1000).contains(&credits) && state.principal_to_user(principal).is_none() {
                return Err("at least 1000 credits are needed to join".to_string());
            }
            Ok(state.e8s_for_one_xdr)
        })?;
        let invoice = Invoices::outstanding(&principal, credits, e8s_for_one_xdr).await?;

        mutate(|state| state.redeem_payment(principal))?;
        Ok(invoice)
    }

    /// Converts a received payment to credits if the payer is a user already.
    fn redeem_payment(&mut self, principal: Principal) -> Result<(), String> {
        let Some(invoice) = self.accounting.unredeemed(&principal) else {
            return Ok(());
        };
        let credits = if invoice.credits > 0 {
            invoice.credits
        } else {
            // The payment was received by an older version:
            // base_e8s = e8s_for_one_xdr * credits / 1000
            // So: credits = base_e8s * 1000 / e8s_for_one_xdr
            let base_e8s = if invoice.base_e8s == 0 {
                invoice.e8s
            } else {
                invoice.base_e8s
            };
            let invoice_credits = base_e8s * 1000 / self.e8s_for_one_xdr.max(1);
            ((invoice.paid_e8s as f64 / base_e8s.max(1) as f64) * invoice_credits as f64) as Credits
        };
        if let Some(user) = self.principal_to_user_mut(principal) {
            user.change_credits(credits, CreditsDelta::Plus, "top up with ICP".to_string())?;
            self.accounting.close(&principal);
        }
        Ok(())
    }

    pub fn validate_username(&self, name: &str) -> Result<(), String> {
        let name = name.to_lowercase();
        if self.users.values().any(|user| {
            std::iter::once(&user.name)
                .chain(user.previous_names.iter())
                .map(|name| name.to_lowercase())
                .any(|existing_name| existing_name == name)
        }) {
            return Err("taken".into());
        }
        if name.len() < 2 || name.len() > 16 {
            return Err("should be between 2 and 16 characters".into());
        }
        if !name
            .chars()
            .all(|c| char::is_ascii(&c) && char::is_alphanumeric(c))
        {
            return Err("should be a latin alpha-numeric string".into());
        }
        if name
            .chars()
            .next()
            .map(|c| !char::is_ascii_alphabetic(&c))
            .unwrap_or_default()
        {
            return Err("first character can't be a number".into());
        }
        if name.chars().all(|c| char::is_ascii_digit(&c)) {
            return Err("should have at least one character".into());
        }
        if RESERVED_USER_NAMES.contains(&name.as_str()) {
            return Err("reserved handle".into());
        }
        Ok(())
    }

    pub fn posts_by_tags(
        &self,
        realm: Option<RealmId>,
        tags: Vec<String>,
        users: Vec<UserId>,
        offset: PostId,
    ) -> Box<dyn Iterator<Item = &'_ Post> + '_> {
        let query: BTreeSet<_> = tags.into_iter().map(|tag| tag.to_lowercase()).collect();
        Box::new(
            self.posts_with_tags(realm, offset, true)
                .filter(move |post| {
                    (users.is_empty() || users.contains(&post.user))
                        && query
                            .iter()
                            .all(|tag| post.tags.iter().any(|other| other.to_lowercase() == *tag))
                }),
        )
    }

    fn posts_with_tags<'a>(
        &'a self,
        realm_id: Option<RealmId>,
        offset: PostId,
        with_comments: bool,
    ) -> Box<dyn Iterator<Item = &'a Post> + 'a> {
        Box::new(
            self.posts_with_tags
                .iter()
                .rev()
                .skip_while(move |post_id| offset > 0 && *post_id > &offset)
                .take_while(within_query_budget)
                .filter_map(move |i| Post::get(self, i))
                .filter(move |post| {
                    !post.is_deleted()
                        && (with_comments || post.parent.is_none())
                        && (realm_id.is_none() || post.realm == realm_id)
                }),
        )
    }

    pub fn last_posts<'a>(
        &'a self,
        realm_id: Option<RealmId>,
        offset: PostId,
        genesis: Time,
        with_comments: bool,
    ) -> Box<dyn Iterator<Item = &'a Post> + 'a> {
        let iter: Box<dyn Iterator<Item = _>> =
            match realm_id.and_then(|realm_id| self.realms.get(&realm_id)) {
                Some(realm) => {
                    let mut ids = realm
                        .posts
                        .iter()
                        .copied()
                        .filter(|id| offset == 0 || *id <= offset)
                        .collect::<Vec<_>>();
                    // A post that was moved into a realm is at the end of its list.
                    ids.sort_unstable();
                    Box::new(ids.into_iter().rev())
                }
                _ => {
                    // The offset is a post of the feed, like in all other lists.
                    let last_id = if offset > 0 {
                        offset.saturating_add(1).min(self.next_post_id)
                    } else {
                        self.next_post_id
                    };
                    Box::new((0..last_id).rev())
                }
            };
        self.load_posts(iter, genesis, with_comments)
    }

    /// Loads the posts one by one, only as many as are asked for.
    fn load_posts<'a>(
        &'a self,
        ids: impl Iterator<Item = PostId> + 'a,
        genesis: Time,
        with_comments: bool,
    ) -> Box<dyn Iterator<Item = &'a Post> + 'a> {
        Box::new(
            ids.take_while(within_query_budget)
                .filter_map(move |id| Post::get(self, &id))
                .take_while(move |post| post.creation_timestamp() >= genesis)
                .filter(move |post| !post.is_deleted() && (with_comments || post.parent.is_none())),
        )
    }

    /// Returns the hashtags of the recent discussions with the number of posts. Spellings that only
    /// differ in capitals are one hashtag, shown the way most posts write it. Only looks at posts in
    /// the heap, nothing is loaded from the archive for this.
    pub fn recent_tags(&self, realm: Option<RealmId>, n: u64) -> Vec<(String, u64)> {
        // Hashtag without capitals -> number of posts, and number of posts per spelling
        let mut tags: HashMap<String, (u64, BTreeMap<&String, u64>)> = Default::default();
        let mut tags_found = 0;
        for post in self
            .posts
            .values()
            .rev()
            .take_while(within_query_budget)
            // We only count tags of root posts, if they have comments or reactions
            .filter(|post| {
                post.parent.is_none()
                    && !post.tags.is_empty()
                    && !post.is_deleted()
                    && !(post.reactions.is_empty() && post.children.is_empty())
                    && (realm.is_none() || post.realm == realm)
            })
        {
            // `#Foo #foo` in one post is one hashtag.
            let spellings: BTreeMap<_, _> = post
                .tags
                .iter()
                .map(|tag| (tag.to_lowercase(), tag))
                .collect();
            for (tag, spelling) in spellings {
                let (posts, uses) = tags.entry(tag).or_default();
                *posts += 1;
                *uses.entry(spelling).or_default() += 1;
                if *posts == 2 {
                    tags_found += 1;
                }
            }
            if tags_found >= n {
                break;
            }
        }
        tags.into_values()
            .filter(|(posts, _)| *posts > 1)
            .filter_map(|(posts, uses)| {
                uses.into_iter()
                    .max_by_key(|(_, uses)| *uses)
                    .map(|(spelling, _)| (spelling.clone(), posts))
            })
            .collect()
    }

    /// Returns an iterator of posts from the root post to the post `id`.
    pub fn thread(&self, id: PostId) -> Box<dyn Iterator<Item = PostId>> {
        let mut result = Vec::new();
        let mut curr = id;
        while let Some(Post { id, parent, .. }) = Post::get(self, &curr) {
            result.push(*id);
            if let Some(parent_id) = parent {
                curr = *parent_id
            } else {
                break;
            }
        }
        Box::new(result.into_iter().rev())
    }

    pub fn user(&self, handle: &str) -> Option<&User> {
        // No user name, user id or principal is longer than this. Without the check, the search
        // through all names below gets very expensive for a very long handle, and handles also
        // come from page requests that anybody can send.
        if handle.len() > MAX_USER_HANDLE_LENGTH {
            return None;
        }
        match Principal::from_text(handle) {
            Ok(principal) => self.principal_to_user_or_cold_wallet(principal),
            _ => handle
                .parse::<u64>()
                .ok()
                .and_then(|id| self.users.get(&id))
                .or_else(|| {
                    let handle = handle.to_lowercase();
                    self.users.values().find(|user| {
                        std::iter::once(&user.name)
                            .chain(user.previous_names.iter())
                            .any(|name| name.to_lowercase() == handle)
                    })
                }),
        }
    }

    /// Resolves the user authenticated by the principal.
    ///
    /// Linked cold wallets are deliberately not resolved: they only hold tokens and must never be
    /// able to act on behalf of the user. In older versions, anyone could link a wallet to any user
    /// without their approval.
    pub fn principal_to_user(&self, principal: Principal) -> Option<&User> {
        self.principal_to_user_or_cold_wallet(principal)
            .filter(|user| user.principal == principal)
    }

    /// Mutable version of `principal_to_user` with the same restriction.
    pub fn principal_to_user_mut(&mut self, principal: Principal) -> Option<&mut User> {
        let id = self.principals.get(&principal)?;
        self.users
            .get_mut(id)
            .filter(|user| user.principal == principal)
    }

    /// Like `principal_to_user`, but also resolves linked cold wallets. Use it only for token
    /// accounting and lookups, never for authorization.
    pub fn principal_to_user_or_cold_wallet(&self, principal: Principal) -> Option<&User> {
        self.principals
            .get(&principal)
            .and_then(|id| self.users.get(id))
    }

    fn new_user_id(&mut self) -> UserId {
        let id = self.next_user_id;
        self.next_user_id += 1;
        id
    }

    fn new_post_id(&mut self) -> PostId {
        let id = self.next_post_id;
        self.next_post_id += 1;
        id
    }

    pub fn logs(&self) -> Box<dyn Iterator<Item = &'_ Event> + '_> {
        Box::new(self.logger.events.values().flatten())
    }

    pub fn recovery_state(&self) -> (String, Vec<Principal>) {
        let (votes, voting_power) = self.votes_for_emergency_release();
        let emergency_release = format!(
            "Binary set: {}, votes: {}% (required: {}%)",
            !self.emergency_binary.is_empty(),
            votes * 100 / voting_power.max(1),
            CONFIG.proposal_approval_threshold
        );
        (
            emergency_release,
            self.emergency_votes.keys().cloned().collect(),
        )
    }

    pub fn stats(&self, now: Time) -> Stats {
        let mut arbiters = Vec::new();
        let mut users_online = 0;
        let mut invited_users = 0;
        let mut active_users = 0;
        let mut credits = 0;
        for user in self.users.values() {
            if user.arbiter {
                arbiters.push(user);
            }
            if now < user.last_activity + CONFIG.online_activity_minutes {
                users_online += 1;
            }
            if user.invited_by.is_some() {
                invited_users += 1;
            }
            if user.active_within_weeks(now, 1) {
                active_users += 1;
            }
            credits += user.credits();
        }
        arbiters.sort_unstable_by_key(|u| u.id);
        let posts = self.root_posts;
        let volume_day = self
            .ledger
            .iter()
            .rev()
            .take_while(|tx| tx.timestamp + DAY >= now)
            .filter(|tx| {
                // Only include actual token movements, not approvals or burns
                match &tx.kind {
                    Some(token::TransactionKind::Approve) => false,
                    Some(token::TransactionKind::Burn) => false,
                    _ => true, // Include Transfer, Mint, TransferFrom, and legacy transactions
                }
            })
            .map(|tx| tx.amount)
            .sum();
        let volume_week = self
            .ledger
            .iter()
            .rev()
            .take_while(|tx| tx.timestamp + WEEK >= now)
            .filter(|tx| {
                // Only include actual token movements, not approvals or burns
                match &tx.kind {
                    Some(token::TransactionKind::Approve) => false,
                    Some(token::TransactionKind::Burn) => false,
                    _ => true, // Include Transfer, Mint, TransferFrom, and legacy transactions
                }
            })
            .map(|tx| tx.amount)
            .sum();
        let fees_burned = self.ledger.iter().map(|tx| tx.fee).sum();

        Stats {
            fees_burned,
            volume_day,
            volume_week,
            minting_ratio: self.minting_ratio(),
            e8s_for_one_xdr: self.e8s_for_one_xdr,
            e8s_revenue_per_1k: self.last_revenues.iter().sum::<u64>()
                / self.last_revenues.len().max(1) as u64,
            team_tokens: self.team_tokens.clone(),
            meta: format!("Memory health: {}", self.memory.health("MB")),
            module_hash: self.module_hash.clone(),
            canister_id: ic_cdk::id(),
            last_upgrade: self.last_upgrade,
            last_weekly_chores: self.last_weekly_chores,
            last_daily_chores: self.last_daily_chores,
            last_hourly_chores: self.last_hourly_chores,
            canister_cycle_balance: canister_balance(),
            users: self.users.len(),
            posts,
            comments: Post::count(self) - posts,
            credits,
            burned_credits: self.burned_cycles,
            burned_credits_total: self.burned_cycles_total,
            total_revenue_shared: self.total_revenue_shared,
            total_rewards_shared: self.total_rewards_shared,
            account: invoices::main_account().to_string(),
            users_online,
            arbiters: arbiters.into_iter().map(|u| u.id).collect(),
            state_size: stable_size() << 16,
            invited_users,
            active_users,
            circulating_supply: self.balances.values().sum(),
            buckets: self
                .storage
                .buckets
                .iter()
                .map(|(id, size)| (id.to_string(), *size))
                .collect(),
            max_holder_tokens: self.max_holder_tokens,
        }
    }

    pub fn vote_on_report(
        &mut self,
        principal: Principal,
        domain: String,
        id: u64,
        vote: bool,
    ) -> Result<(), String> {
        let reporter = self.principal_to_user(principal).ok_or("no user found")?;
        let reporter_id = reporter.id;
        if !reporter.arbiter {
            return Err("only arbiters can vote on reports".into());
        }
        let arbiters = self.users.values().filter(|u| u.arbiter).count();
        let (user_id, report, penalty, subject) = match domain.as_str() {
            "post" => {
                let (user_id, report, files) = Post::mutate(self, &id, |post| {
                    let files = post.vote_on_report(arbiters, reporter_id, vote)?;
                    let report = post.report.clone().ok_or("no report")?;
                    Ok((post.user, report, files))
                })?;
                self.storage.schedule_erasure(files);
                (
                    user_id,
                    report,
                    CONFIG.reporting_penalty_post,
                    format!("post [{0}](#/post/{0})", id),
                )
            }
            "misbehaviour" => {
                if reporter_id == id {
                    return Err("votes on own reports are not accepted".into());
                }
                let report = self
                    .users
                    .get_mut(&id)
                    .and_then(|u| u.report.as_mut())
                    .ok_or("no user found")?;
                report.vote(arbiters, reporter_id, vote)?;
                (
                    id,
                    report.clone(),
                    CONFIG.reporting_penalty_misbehaviour,
                    format!("user [{0}](#/user/{0})", id),
                )
            }
            _ => return Err("unknown report type".into()),
        };
        if report.closed {
            if domain == "post" {
                let post_reports = &mut self
                    .users
                    .get_mut(&user_id)
                    .expect("no user found")
                    .post_reports;
                if report.rejected() {
                    post_reports.remove(&id);
                } else {
                    post_reports.insert(id, report.timestamp);
                }
            }
            reports::finalize_report(self, &report, &domain, penalty, user_id, subject)
        } else {
            Ok(())
        }
    }

    pub fn vote_on_poll(
        &mut self,
        principal: Principal,
        time: u64,
        post_id: PostId,
        vote: u16,
        anonymously: bool,
    ) -> Result<(), String> {
        let user = self
            .principal_to_user(principal)
            .ok_or_else(|| "no user found".to_string())?;
        let (user_id, user_realms) = (user.id, user.realms.clone());
        let post = Post::get(self, &post_id).ok_or("no post found")?;
        if !matches!(post.extension, Some(Extension::Poll(_))) {
            return Err("no poll found".into());
        }
        Post::mutate_in_place(self, &post_id, |post| {
            post.vote_on_poll(user_id, user_realms, time, vote, anonymously)
        })
    }

    pub fn report(
        &mut self,
        principal: Principal,
        domain: String,
        id: u64,
        reason: String,
    ) -> Result<(), String> {
        if reason.len() > CONFIG.max_report_length {
            return Err("reason too long".into());
        }
        let credits_required = if domain == "post" {
            CONFIG.reporting_penalty_post
        } else {
            CONFIG.reporting_penalty_misbehaviour
        } / 2;
        let user_id = match self.principal_to_user(principal) {
            Some(user) if user.total_balance() < 10 * CONFIG.transaction_fee => {
                return Err("no reports with low token balance".into())
            }
            Some(user) if user.rewards() < 0 => {
                return Err("no reports with negative reward balance possible".into())
            }
            Some(user) if user.credits() >= credits_required => user.id,
            _ => {
                return Err(format!(
                    "at least {} credits needed for this report",
                    credits_required
                ))
            }
        };
        let report = Report {
            reporter: user_id,
            reason,
            timestamp: time(),
            ..Default::default()
        };

        match domain.as_str() {
            "post" => {
                let post = Post::get(self, &id).ok_or("post not found")?;
                if post.is_deleted() {
                    return Err("post deleted".into());
                }
                let post_author_id = post.user;
                // Check if post author is protected (users 0 and 2)
                if post_author_id == 0 || post_author_id == 2 {
                    return Err("posts by this user cannot be reported".into());
                }
                if post_author_id == user_id {
                    return Err("you cannot report your own posts".into());
                }
                let post_user = Post::mutate(self, &id, |post| {
                    if post.report.as_ref().map(|r| !r.closed).unwrap_or_default() {
                        return Err("this post is already reported".into());
                    }
                    post.report = Some(report.clone());
                    Ok(post.user)
                })?;
                self.notify_with_predicate(
                    &|u| u.arbiter && u.id != user_id,
                    "This post was reported. Please review the report!",
                    Predicate::ReportOpen(id),
                );
                let post_author = self.users.get_mut(&post_user).expect("no user found");
                post_author.notify(format!(
                    "Your [post](#/post/{}) was reported. Consider deleting it to avoid rewards and credit penalties. The reason for the report: {}",
                    id, quote(&report.reason, MAX_QUOTED_REASON_LENGTH)
                ));
            }
            "misbehaviour" => {
                // Users 0 and 2 are protected from reports
                if id == 0 || id == 2 {
                    return Err("this user cannot be reported".into());
                }
                if id == user_id {
                    return Err("you cannot report yourself".into());
                }
                let misbehaving_user = self.users.get_mut(&id).ok_or("no user found")?;
                match &misbehaving_user.report {
                    Some(report) if !report.closed => {
                        return Err("this user is already reported".into())
                    }
                    // There is only one report per user, so a new one would end the consequences
                    // of the confirmed one.
                    Some(report) if report.recently_confirmed() => {
                        return Err("a recent report of this user is already confirmed".into())
                    }
                    _ => {}
                }
                misbehaving_user.report = Some(report);
                let user_name = misbehaving_user.name.clone();
                self.notify_with_predicate(
                    &|u| u.arbiter && u.id != id,
                    format!("The user @{} was reported. Please open their profile and review the report!", user_name),
                    Predicate::UserReportOpen(id),
                );
            }
            _ => unimplemented!(),
        }

        Ok(())
    }

    /// Adds an image that was stored in a bucket to its post.
    pub fn add_file(
        &mut self,
        post_id: &PostId,
        key: String,
        position: storage::Position,
    ) -> Result<(), String> {
        let deleted = Post::mutate(self, post_id, |post| {
            if !post.is_deleted() {
                post.files.insert(key.clone(), position);
            }
            Ok(post.is_deleted())
        })?;
        // The post was deleted while the image was being stored.
        if deleted {
            self.storage.schedule_erasure(Some((key, position)));
        }
        Ok(())
    }

    pub fn delete_post(
        &mut self,
        principal: Principal,
        post_id: PostId,
        versions: Vec<String>,
    ) -> Result<(), String> {
        let post = Post::get(self, &post_id).ok_or("no post found")?.clone();
        if self.principal_to_user(principal).map(|user| user.id) != Some(post.user) {
            return Err("not authorized".into());
        }
        if post.is_deleted() {
            return Err("post already deleted".into());
        }
        // The hashes of the versions are stored and mark the post as deleted.
        if versions.is_empty()
            || versions.len() > post.patches.len() + 1
            || versions
                .iter()
                .any(|version| version.chars().count() > CONFIG.max_post_length)
        {
            return Err("wrong arguments".into());
        }

        let has_open_report = post.report.map(|report| !report.closed).unwrap_or_default();

        let comments_tree_penalty =
            post.tree_size as Credits * CONFIG.post_deletion_penalty_factor as Credits;
        let rewards = config::reaction_rewards();
        let reaction_costs = post
            .reactions
            .iter()
            .filter_map(|(r_id, users)| {
                let cost = rewards.get(r_id).copied().unwrap_or_default();
                (cost > 0).then_some((users, cost as Credits))
            })
            .collect::<Vec<_>>();

        let costs: Credits = CONFIG.post_cost
            + reaction_costs
                .iter()
                .map(|(users, cost)| users.len() as Credits * cost)
                .sum::<Credits>()
            + comments_tree_penalty;
        if costs > self.users.get(&post.user).ok_or("no user found")?.credits() {
            return Err(format!(
                "not enough credits (this post requires {} credits to be deleted)",
                costs
            ));
        }

        let mut rewards_penalty = post.children.len() as i64 * CONFIG.response_reward as i64;

        // refund rewards
        for (users, amount) in reaction_costs {
            for user_id in users {
                self.credit_transfer(
                    post.user,
                    *user_id,
                    amount,
                    0,
                    Destination::Credits,
                    format!("rewards refund after deletion of post {}", post.id),
                    None,
                )?;
                rewards_penalty = rewards_penalty.saturating_add(amount as i64);
            }
        }

        // penalize for comments tree destruction
        self.charge_in_realm(
            post.user,
            CONFIG.post_cost + comments_tree_penalty,
            post.realm.as_ref(),
            format!("deletion of post [{0}](#/post/{0})", post.id),
        )?;

        // subtract all rewards from rewards
        let user = self.users.get_mut(&post.user).expect("no user found");
        user.change_rewards(
            -rewards_penalty,
            format!("deletion of post [{0}](#/post/{0})", post.id),
        );
        user.post_reports.remove(&post.id);

        match &post.extension {
            Some(Extension::Proposal(proposal_id)) => {
                // Extensions are client-supplied, so make sure this is the actual proposal post.
                // The result of a finished proposal can't be changed anymore.
                if let Some(proposal) = self.proposals.iter_mut().find(|p| {
                    &p.id == proposal_id && p.post_id == post_id && p.status == Status::Open
                }) {
                    proposal.status = Status::Cancelled
                }
            }
            Some(Extension::Poll(_)) => {
                self.pending_polls.remove(&post_id);
            }
            _ => {}
        };

        let files = Post::mutate(self, &post_id, |post| Ok(post.delete(versions)))
            .expect("couldn't delete post");
        self.storage.schedule_erasure(files);

        if has_open_report {
            self.denotify_users(&|u| u.arbiter);
        }

        Ok(())
    }

    pub fn react(
        &mut self,
        principal: Principal,
        post_id: PostId,
        reaction: u16,
        time: Time,
    ) -> Result<(), String> {
        let delta: i64 = match CONFIG.reactions.iter().find(|(id, _)| id == &reaction) {
            Some((_, delta)) => *delta,
            _ => return Err("unknown reaction".into()),
        };
        let user = self
            .principal_to_user(principal)
            .ok_or("no user for principal found")?;
        let user_id = user.id;
        let user_credits = user.credits();
        let user_balance = user.total_balance();
        let user_controversial = user.controversial();
        let post = Post::get(self, &post_id).ok_or("post not found")?.clone();
        if post.is_deleted() {
            return Err("post deleted".into());
        }
        if post.user == user.id {
            return Err("reactions to own posts are forbidden".into());
        }
        if post
            .reactions
            .values()
            .flatten()
            .any(|user_id| user_id == &user.id)
        {
            return Err("multiple reactions are forbidden".into());
        }

        let log = format!("reaction to post [{0}](#/post/{0})", post_id);
        // Users initiate a credit transfer for upvotes, but burn their own credits on
        // downvotes (15 credits)
        if delta < 0 {
            if user_controversial {
                return Err(
                    "no downvotes for users with confirmed reports or negative reward balance"
                        .into(),
                );
            }
            if user.total_balance() < token::base() {
                return Err("no downvotes for users with low token balance".into());
            }
            if self
                .users
                .get(&post.user)
                .map(|user| user.blacklist.contains(&user_id))
                .unwrap_or_default()
            {
                return Err("you cannot react on posts of users who blocked you".into());
            }

            self.charge_in_realm(user_id, 15, post.realm.as_ref(), log)?;
            let author = self.users.get_mut(&post.user).expect("user not found");
            author.downvotes.insert(user_id, time);
        } else {
            let mut recipients = vec![post.user];
            if let Some(Extension::Repost(post_id)) = post.extension.as_ref() {
                let original_author = Post::get(self, post_id)
                    .expect("no reposted post found")
                    .user;
                if original_author != user_id {
                    recipients.push(original_author)
                }
            }
            let eff_delta = (delta / recipients.len() as i64) as Credits;
            let fee = config::reaction_fee(reaction);
            // Otherwise, only one of the recipients could get their share
            if user_credits < delta as Credits + fee {
                return Err("not enough credits".into());
            }
            let eff_fee = fee / recipients.len() as Credits;
            // If delta is not divisible by 2, the original post author gets the rest
            let params = vec![
                (eff_delta, eff_fee),
                (
                    eff_delta
                        + delta.saturating_sub(recipients.len() as i64 * eff_delta as i64)
                            as Credits,
                    eff_fee + fee.saturating_sub(recipients.len() as u64 * eff_fee) as Credits,
                ),
            ];

            for (recipient, (delta, fee)) in recipients.iter().zip(params) {
                self.credit_transfer(
                    user_id,
                    *recipient,
                    delta,
                    fee,
                    Destination::Rewards,
                    log.clone(),
                    None,
                )?;
                // Only track karma donations for non-controversial users
                // Controversial users can still transfer rewards, but their reactions
                // won't count toward recipients' token minting
                if !user_controversial {
                    self.principal_to_user_mut(principal)
                        .expect("no user for principal found")
                        .karma_donations
                        .entry(*recipient)
                        .and_modify(|donated| *donated = donated.saturating_add(delta))
                        .or_insert(delta);
                }
            }
        }

        self.principal_to_user_mut(principal)
            .expect("no user for principal found")
            .last_activity = time;
        Post::mutate(self, &post_id, |post| {
            post.reactions.entry(reaction).or_default().insert(user_id);
            if !user_controversial {
                post.make_hot(user_id, user_balance);
            }
            Ok(())
        })
    }

    pub fn toggle_following_user(&mut self, principal: Principal, followee_id: UserId) -> bool {
        let (added, notify, (user_id, name, about, num_followers, user_filter)) = {
            let user = match self.principal_to_user_mut(principal) {
                Some(user) => user,
                _ => return false,
            };
            if user.id == followee_id {
                return false;
            }
            let added = if user.followees.contains(&followee_id) {
                user.followees.remove(&followee_id);
                false
            } else {
                user.followees.insert(followee_id);
                user.filters.users.remove(&followee_id);
                true
            };
            (
                added,
                added && user.can_notify_followee(followee_id, time()),
                (
                    user.id,
                    user.name.clone(),
                    user.about.clone(),
                    user.followers.len(),
                    user.get_filter(),
                ),
            )
        };
        let followee = self.users.get_mut(&followee_id).expect("User not found");
        if added {
            followee.followers.insert(user_id);
            if notify && followee.accepts(user_id, &user_filter) {
                let about = if about.trim().is_empty() {
                    "no info".into()
                } else {
                    quote(&about, MAX_QUOTED_BIO_LENGTH)
                };
                followee.notify(format!(
                    "@{} followed you ({}, `{}` followers)",
                    name, about, num_followers
                ));
                push::collect(
                    followee.principal,
                    "follow",
                    &name,
                    String::new(),
                    format!("/#/user/{}", name),
                    format!("follow-{}", user_id),
                );
            }
        } else {
            followee.followers.remove(&user_id);
        }
        added
    }

    pub fn migrate(
        &mut self,
        principal: Principal,
        new_principal_str: String,
    ) -> Result<(), String> {
        if self.voted_on_pending_proposal(principal) {
            return Err("pending proposal with the current principal as voter exists".into());
        }
        let new_principal = Principal::from_text(new_principal_str).map_err(|e| e.to_string())?;
        if new_principal == Principal::anonymous() {
            return Err("wrong principal".into());
        }
        if self.principals.contains_key(&new_principal) {
            return Err("principal already assigned to a user".into());
        }
        if self
            .ledger
            .iter()
            .any(|tx| tx.to.owner == new_principal || tx.from.owner == new_principal)
        {
            return Err("this principal cannot be used".into());
        }

        let old_balance = self
            .balances
            .get(&account(principal))
            .copied()
            .unwrap_or_default();
        let all_balances = self.balances.values().sum::<Token>();

        let user_id = self
            .principals
            .remove(&principal)
            .ok_or("no principal found")?;
        if self.migrations.contains(&user_id) {
            return Err("this user has migrated".into());
        }

        self.principals.insert(new_principal, user_id);

        let user = self.users.get_mut(&user_id).expect("no user found");
        assert_eq!(user.principal, principal, "unexpected old principal");

        user.principal = new_principal;
        user.account = AccountIdentifier::new(&new_principal, &DEFAULT_SUBACCOUNT).to_string();
        for tx in &mut self.ledger {
            if tx.to.owner == principal {
                tx.to.owner = new_principal;
            }
            if tx.from.owner == principal {
                tx.from.owner = new_principal;
            }
        }
        match token::balances_from_ledger(&self.ledger) {
            Ok(balances) => {
                let user = self.users.get_mut(&user_id).expect("no user found");
                user.balance = balances
                    .get(&account(user.principal))
                    .copied()
                    .unwrap_or_default();
                user.cold_balance = user
                    .cold_wallet
                    .and_then(|principal| balances.get(&account(principal)).copied())
                    .unwrap_or_default();
                self.balances = balances;
            }
            Err(err) => panic!("can't migrate: {:?}", err),
        }

        assert_eq!(
            old_balance,
            self.balances
                .get(&account(new_principal))
                .copied()
                .unwrap_or_default()
        );
        assert_eq!(all_balances, self.balances.values().sum::<Token>());
        self.migrations.insert(user_id);
        Ok(())
    }
}

// Returns the latest approved release that wasn't installed yet. Binaries don't survive upgrades.
fn pending_release(proposals: &[Proposal]) -> Option<&Release> {
    proposals
        .iter()
        .rev()
        .find_map(|proposal| match &proposal.payload {
            Payload::Release(release)
                if proposal.status == Status::Executed && !release.binary.is_empty() =>
            {
                Some(release)
            }
            _ => None,
        })
}

// Checks if any feed represents the superset for the given tag set.
// The `strict` option requires the sets to be equal.
fn covered_by_feeds(
    feeds: &[BTreeSet<String>],
    tags: &BTreeSet<String>,
    strict: bool,
) -> Option<usize> {
    for (i, feed) in feeds.iter().enumerate() {
        if strict && tags.len() != feed.len() {
            continue;
        }
        if feed.iter().all(|tag| tags.contains(tag)) {
            return Some(i);
        }
    }
    None
}

pub fn parse_amount(amount: &str, token_decimals: u8) -> Result<u64, String> {
    let parse = |s: &str| {
        s.parse::<u64>()
            .map_err(|err| format!("couldn't parse as u64: {:?}", err))
    };
    match &amount.split('.').collect::<Vec<_>>().as_slice() {
        [tokens] => Ok(parse(tokens)? * 10_u64.pow(token_decimals as u32)),
        [tokens, after_comma] => {
            let mut after_comma = after_comma.to_string();
            while after_comma.len() < token_decimals as usize {
                after_comma.push('0');
            }
            let after_comma = &after_comma[..token_decimals as usize];
            Ok(parse(tokens)? * 10_u64.pow(token_decimals as u32) + parse(after_comma)?)
        }
        _ => Err(format!("can't parse amount {}", amount)),
    }
}

pub fn display_tokens(amount: u64, decimals: u32) -> String {
    let base = 10_u64.pow(decimals);
    if decimals == 8 {
        format!("{}.{:08}", amount / base, (amount % base) as usize)
    } else {
        format!("{}.{:02}", amount / base, (amount % base) as usize)
    }
}

#[cfg(test)]
pub(crate) mod tests {

    use super::*;
    use crate::STATE;
    use post::Post;

    pub fn pr(n: u8) -> Principal {
        let v = vec![0, n];
        Principal::from_slice(&v)
    }

    fn create_realm(state: &mut State, user: Principal, name: String) -> Result<(), String> {
        let id = state
            .principal_to_user(user)
            .map(|user| user.id)
            .unwrap_or_default();
        let realm = Realm {
            description: "Test description".into(),
            controllers: BTreeSet::from([id]),
            ..Default::default()
        };
        state.create_realm(user, name, realm)
    }

    pub fn create_user(state: &mut State, p: Principal) -> UserId {
        create_user_with_params(state, p, &p.to_string().replace('-', ""), 1000)
    }

    pub fn create_user_with_credits(state: &mut State, p: Principal, credits: Credits) -> UserId {
        create_user_with_params(state, p, &p.to_string().replace('-', ""), credits)
    }

    pub fn insert_balance(state: &mut State, principal: Principal, amount: Token) {
        state.minting_mode = true;
        token::mint(state, account(principal), amount);
        state.minting_mode = false;
        if let Some(user) = state.principal_to_user_mut(principal) {
            user.balance = amount;
            user.change_rewards((amount / token::base()) as i64, "");
        }
    }

    fn create_user_with_params(
        state: &mut State,
        p: Principal,
        name: &str,
        credits: Credits,
    ) -> UserId {
        state
            .new_user(p, 0, name.to_string(), Some(credits))
            .unwrap()
    }

    #[test]
    fn test_active_voting_power() {
        STATE.with(|cell| {
            cell.replace(Default::default());
            let state = &mut *cell.borrow_mut();

            for i in 0..3 {
                create_user(state, pr(i));
                insert_balance(state, pr(i), (((i + 1) as u64) << 2) * 10000);
            }

            let voters = state.active_voters(0).collect::<BTreeMap<_, _>>();
            assert_eq!(*voters.get(&0).unwrap(), (1 << 2) * 10000);
            assert_eq!(*voters.get(&1).unwrap(), (2 << 2) * 10000);
            assert_eq!(*voters.get(&2).unwrap(), (3 << 2) * 10000);

            // link cold wallet
            let cold_balance = 1000000;
            insert_balance(state, pr(200), cold_balance);
            let user = state.users.get(&1).unwrap();
            assert_eq!(user.total_balance(), 80000);
            assert_eq!(state.principals.len(), 3);
            state.expect_cold_wallet(pr(1), pr(200)).unwrap();
            state.link_cold_wallet(pr(200), 1).unwrap();
            assert_eq!(state.principals.len(), 4);
            // the wallet counts towards the balance, but can't act as the user
            assert!(state.principal_to_user(pr(200)).is_none());
            assert!(state.principal_to_user_mut(pr(200)).is_none());
            assert_eq!(
                state.principal_to_user_or_cold_wallet(pr(200)).unwrap().id,
                1
            );
            let user = state.users.get(&1).unwrap();
            assert_eq!(user.total_balance(), 80000 + cold_balance);
            assert_eq!(
                state.link_cold_wallet(pr(200), 0),
                Err("this wallet is linked already".into())
            );
            let voters = state.active_voters(0).collect::<BTreeMap<_, _>>();
            assert_eq!(*voters.get(&1).unwrap(), (2 << 2) * 10000 + cold_balance);

            state.proposals.push(Proposal {
                id: 0,
                proposer: 0,
                timestamp: 0,
                post_id: 0,
                status: Status::Open,
                payload: Payload::Noop,
                bulletins: vec![(1, false, 1000)],
                voting_power: 1000000,
            });
            assert_eq!(
                state.unlink_cold_wallet(pr(200)),
                Err("a vote on a pending proposal detected".into())
            );
            // tokens of the cold wallet are locked by the vote too
            assert!(state.voted_on_pending_proposal(pr(200)));

            state.proposals[0].status = Status::Executed;
            assert!(state.unlink_cold_wallet(pr(200)).is_ok(),);
            let user = state.principal_to_user(pr(1)).unwrap();
            assert_eq!(user.id, 1);
            assert!(user.cold_wallet.is_none());
            assert_eq!(state.principals.len(), 3);

            let voters = state.active_voters(0).collect::<BTreeMap<_, _>>();
            assert_eq!(*voters.get(&1).unwrap(), (2 << 2) * 10000);

            // check user acitivity
            let now = 4 * WEEK;
            state.principal_to_user_mut(pr(1)).unwrap().last_activity = now;
            let voters = state.active_voters(now).collect::<BTreeMap<_, _>>();
            assert_eq!(voters.len(), 1);
            assert_eq!(*voters.get(&1).unwrap(), (2 << 2) * 10000);
        })
    }

    #[test]
    fn test_archiving_log() {
        let mut logger = Logger::default();
        logger.debug("Upgrade succeeded");
        for i in 0..400 {
            logger.archiving(format!("`{}` posts archived", i));
        }
        // The reports have a list of their own with the last 300 of them.
        assert_eq!(logger.events.len(), 2);
        assert_eq!(logger.events["DEBUG"].len(), 1);
        let reports = &logger.events["ARCHIVING"];
        assert_eq!(reports.len(), 300);
        assert_eq!(reports[0].message, "`100` posts archived");
        assert_eq!(reports[299].message, "`399` posts archived");
        assert!(reports.iter().all(|event| event.level == "ARCHIVING"));
    }

    #[test]
    fn test_unfinished_chores() {
        let mut logger = Logger::default();
        State::report_unfinished_chores(&mut logger);
        assert!(logger.events.is_empty());

        // The daily chores came to an end, the weekly ones didn't.
        UNFINISHED_CHORES.with_borrow_mut(|unfinished| unfinished.extend(["weekly", "daily"]));
        UNFINISHED_CHORES.with_borrow_mut(|unfinished| unfinished.retain(|name| *name != "daily"));
        State::report_unfinished_chores(&mut logger);
        assert_eq!(logger.events.len(), 1);
        let errors = &logger.events["ERROR"];
        assert_eq!(errors.len(), 1);
        assert!(errors[0].message.contains("weekly chores didn't finish"));

        // They are reported only once.
        State::report_unfinished_chores(&mut logger);
        assert_eq!(logger.events["ERROR"].len(), 1);
    }

    #[test]
    fn test_display_tokens() {
        assert_eq!(display_tokens(10000000, 8), "0.10000000");
        assert_eq!(display_tokens(123456789, 8), "1.23456789");
        assert_eq!(display_tokens(34544, 2), "345.44");
    }

    #[test]
    fn test_amount_parsing() {
        assert_eq!(parse_amount("12.34", 8), Ok(1234000000));
        assert_eq!(parse_amount("0.0034", 8), Ok(340000));
        assert_eq!(parse_amount("00.67", 2), Ok(67));
        assert_eq!(parse_amount("1.25", 2), Ok(125));
        assert_eq!(parse_amount("123.4567", 2), Ok(12345));
        assert_eq!(parse_amount("777", 2), Ok(77700));
        assert_eq!(parse_amount("0777", 2), Ok(77700));
        assert!(parse_amount("34,56", 2).is_err());
    }

    #[test]
    fn test_donated_rewards() {
        STATE.with(|cell| {
            cell.replace(Default::default());
            let state = &mut *cell.borrow_mut();
            let user_0 = create_user_with_params(state, pr(0), "alice", 1000);
            let user_1 = create_user_with_params(state, pr(1), "bob", 100);
            let user_2 = create_user_with_params(state, pr(2), "eve", 50);
            let post_0 =
                Post::create(state, "A".to_string(), &[], pr(1), 0, None, None, None).unwrap();
            let post_1 =
                Post::create(state, "A".to_string(), &[], pr(2), 0, None, None, None).unwrap();
            assert!(state.react(pr(0), post_0, 100, WEEK).is_ok());
            assert!(state.react(pr(0), post_1, 50, WEEK).is_ok());

            let user = state.users.get(&user_0).unwrap();
            assert_eq!(user.karma_donations.len(), 2);
            assert_eq!(user.karma_donations.get(&user_1).unwrap(), &20);
            assert_eq!(user.karma_donations.get(&user_2).unwrap(), &10);

            let post_2 =
                Post::create(state, "B".to_string(), &[], pr(2), 0, None, None, None).unwrap();
            assert!(state.react(pr(0), post_2, 100, WEEK).is_ok());
            let user = state.users.get(&user_0).unwrap();
            assert_eq!(user.karma_donations.len(), 2);
            assert_eq!(user.karma_donations.get(&user_2).unwrap(), &30);
        })
    }

    #[test]
    fn test_credit_transfer() {
        STATE.with(|cell| {
            cell.replace(Default::default());
            let state = &mut *cell.borrow_mut();
            let id1 = create_user_with_params(state, pr(0), "peter", 10000);
            let id2 = create_user_with_params(state, pr(1), "peter", 0);

            assert_eq!(state.users.get(&id2).unwrap().credits(), 0);
            state
                .credit_transfer(
                    id1,
                    id2,
                    1000,
                    CONFIG.credit_transaction_fee,
                    Destination::Credits,
                    "",
                    None,
                )
                .unwrap();
            assert_eq!(state.users.get(&id2).unwrap().credits(), 1000);
            state
                .credit_transfer(
                    id1,
                    id2,
                    1000,
                    CONFIG.credit_transaction_fee,
                    Destination::Credits,
                    "",
                    None,
                )
                .unwrap();
            assert_eq!(state.users.get(&id2).unwrap().credits(), 2000);
            assert_eq!(
                state.users.get(&id1).unwrap().credits(),
                10000 - 2 * (1000 + CONFIG.credit_transaction_fee)
            );
        });
    }

    #[actix_rt::test]
    async fn test_name_change() {
        let id = STATE.with(|cell| {
            cell.replace(Default::default());
            let state = &mut *cell.borrow_mut();
            create_user_with_params(state, pr(0), "peter", 10000)
        });

        read(|state| {
            let user = state.users.get(&id).unwrap();
            assert_eq!(user.name, "peter".to_string());
            assert!(user.previous_names.is_empty());
        });

        // update with wrong principal
        assert!(User::update(
            pr(1),
            Some("john".into()),
            Default::default(),
            Default::default(),
            false,
            false
        )
        .is_err());

        // correct update
        assert!(User::update(
            pr(0),
            Some("john".into()),
            Default::default(),
            Default::default(),
            false,
            false
        )
        .is_ok());

        read(|state| {
            let user = state.users.get(&id).unwrap();
            assert_eq!(user.name, "john".to_string());
            assert_eq!(user.previous_names.as_slice(), &["peter"]);
        });

        // The old name is reserved now
        assert_eq!(
            State::create_user(pr(2), "peter".into(), None).await,
            Err("taken".to_string())
        );
    }

    #[test]
    fn test_payouts() {
        STATE.with(|cell| cell.replace(Default::default()));
        mutate(|state| {
            let e8s_for_one_xdr = 100_000_000;
            let treasury_minimum = CONFIG.min_treasury_balance_xdrs * e8s_for_one_xdr;
            let ids = [(125, 10_000), (-11, 30_000), (0, 30_000), (1, 0)]
                .iter()
                .enumerate()
                .map(|(i, (rewards, balance))| {
                    let principal = pr(i as u8);
                    let id = create_user(state, principal);
                    insert_balance(state, principal, *balance);
                    let user = state.users.get_mut(&id).unwrap();
                    user.change_rewards(rewards - user.rewards(), "");
                    id
                })
                .collect::<Vec<_>>();
            let balances = |state: &State| {
                ids.iter()
                    .map(|id| (state.users[id].rewards(), state.users[id].treasury_e8s))
                    .collect::<Vec<_>>()
            };
            let unpaid = vec![(125, 0), (-11, 0), (0, 0), (1, 0)];
            state.burned_cycles = 4000;

            // Without an exchange rate there is nothing to pay
            assert!(state.affordable_payout(0, u64::MAX).is_none());

            // The treasury can't afford the payout or would fall below the minimum
            state.e8s_for_one_xdr = e8s_for_one_xdr;
            for treasury_balance in [0, treasury_minimum - 1] {
                assert!(state.affordable_payout(0, treasury_balance).is_none());
            }
            state.burned_cycles = 400_000;
            assert!(state.affordable_payout(0, treasury_minimum).is_none());
            assert_eq!(balances(state), unpaid);
            assert_eq!(state.burned_cycles, 400_000);
            assert_eq!(state.burned_cycles_total, 0);
            assert!(state.distribution_reports.is_empty());

            state.burned_cycles = 4000;
            let payout = state.affordable_payout(0, treasury_minimum).unwrap();
            assert_eq!(payout.total(), 412_600_000);
            // Nothing changes until the payout is completed
            assert_eq!(balances(state), unpaid);
            assert_eq!(state.burned_cycles, 4000);

            // Rewards and fees coming in during the payout belong to the next one. Penalties still
            // count.
            let user = state.users.get_mut(&ids[0]).unwrap();
            user.change_rewards(5, "");
            let user = state.users.get_mut(&ids[3]).unwrap();
            user.change_rewards(-3, "");
            state.burned_cycles += 7;

            state.complete_payout(payout);
            assert_eq!(
                balances(state),
                [(5, 112_500_000), (-11, 0), (0, 300_000_000), (-3, 100_000)]
            );
            assert_eq!(state.burned_cycles, 7);
            assert_eq!(state.burned_cycles_total, 4000);
            assert_eq!(state.total_rewards_shared, 12_600_000);
            assert_eq!(state.total_revenue_shared, 400_000_000);
            let report = state.distribution_reports.last().unwrap();
            assert_eq!(report.items.len(), 3);

            // A negative counter doesn't block the rewards
            state.burned_cycles = -5000;
            let payout = state.affordable_payout(0, treasury_minimum).unwrap();
            assert_eq!(payout.total(), 500_000);
            state.complete_payout(payout);
            assert_eq!(state.burned_cycles, -5000);
            assert_eq!(state.users[&ids[0]].rewards(), 0);
            assert!(state.affordable_payout(0, u64::MAX).is_none());
        });
    }

    #[test]
    fn test_revenue_collection() {
        STATE.with(|cell| {
            cell.replace(Default::default());
            let state = &mut *cell.borrow_mut();
            let now = WEEK * CONFIG.voting_power_activity_weeks;

            for (i, (balance, total_rewards, last_activity)) in vec![
                // Active user with 100 tokens and no rewards
                (10000, 0, now),
                // Active, with 200 tokens and some rewards
                (20000, 25, now),
                // Inactive, with 300 tokens and some rewards
                (30000, 25, 0),
            ]
            .into_iter()
            .enumerate()
            {
                let principal = pr(i as u8);
                let id = create_user(state, principal);
                let user = state.users.get_mut(&id).unwrap();
                // remove first whatever rewards is there
                user.change_rewards(-user.rewards(), "");
                user.change_rewards(total_rewards, "");
                user.last_activity = last_activity;
                insert_balance(state, principal, balance);
            }

            let revenue = state.collect_revenue(now, 1000000);
            assert_eq!(revenue.len(), 0);
            state.burned_cycles = 5000;
            let revenue = state.collect_revenue(now, 1000000);
            assert_eq!(revenue.len(), 2);
            assert_eq!(*revenue.get(&0).unwrap(), 1666666);
            assert_eq!(*revenue.get(&1).unwrap(), 3333333);
        });
    }

    #[test]
    fn test_minting() {
        STATE.with(|cell| {
            cell.replace(Default::default());
            let state = &mut *cell.borrow_mut();

            let rewards_insert = |state: &mut State, donor_id, user_id, rewards| {
                state
                    .users
                    .get_mut(&donor_id)
                    .unwrap()
                    .karma_donations
                    .insert(user_id, rewards)
            };

            for i in 0..5 {
                create_user(state, pr(i));
                insert_balance(state, pr(i), (((i + 1) as u64) << 2) * 10000);
                for j in 0..5 {
                    if i != j {
                        rewards_insert(state, i as u64, j as u64, ((j + 1) * (i + 1)) as u64 * 100);
                    }
                }
            }

            let minting_acc = account(Principal::anonymous());
            state
                .balances
                .insert(minting_acc.clone(), CONFIG.maximum_supply);

            // no minting hapened due to max supply
            assert_eq!(state.balances.get(&account(pr(0))).unwrap(), &40000);
            state.minting_mode = true;
            state.mint();
            assert_eq!(state.balances.get(&account(pr(0))).unwrap(), &40000);

            state.balances.remove(&minting_acc);
            state.minting_mode = true;
            state.mint();
            for u in state.users.values() {
                assert!(u.karma_donations.is_empty());
            }

            assert_eq!(state.balances.len(), 5);
            assert_eq!(*state.balances.get(&account(pr(0))).unwrap(), 95155);
            assert_eq!(*state.balances.get(&account(pr(1))).unwrap(), 173510);
            assert_eq!(*state.balances.get(&account(pr(2))).unwrap(), 249761);
            assert_eq!(*state.balances.get(&account(pr(3))).unwrap(), 314877);
            assert_eq!(*state.balances.get(&account(pr(4))).unwrap(), 366688);

            // increase minting ratio
            assert_eq!(state.minting_ratio(), 1);
            insert_balance(state, pr(4), 10000000);
            assert_eq!(state.minting_ratio(), 2);

            // Test circuit breaking
            rewards_insert(state, 4, 3, 301);
            rewards_insert(state, 4, 4, 60_000);

            // Tokens were not minted to to circuit breaking
            state.minting_mode = true;
            state.mint();
            assert_eq!(*state.balances.get(&account(pr(2))).unwrap(), 249761);
            assert_eq!(*state.balances.get(&account(pr(3))).unwrap(), 314877);

            // increase minting ratio to 512:1
            state.balances.insert(account(pr(7)), 60000000);
            assert_eq!(state.minting_ratio(), 128);
        })
    }

    #[test]
    fn test_minting_ratio() {
        STATE.with(|cell| {
            cell.replace(Default::default());
            let state = &mut *cell.borrow_mut();

            assert_eq!(state.minting_ratio(), 1);

            for (supply, ratio) in vec![
                (1, 1),
                (10000000, 2),
                (20000000, 4),
                (30000000, 8),
                (40000000, 16),
                (50000000, 32),
                (60000000, 64),
                (70000000, 128),
                (80000000, 256),
                (90000000, 512),
            ]
            .into_iter()
            {
                state
                    .balances
                    .insert(account(Principal::anonymous()), supply);
                assert_eq!(state.minting_ratio(), ratio);
            }
        })
    }

    #[test]
    fn test_poll_conclusion() {
        STATE.with(|cell| {
            cell.replace(Default::default());
            let state = &mut *cell.borrow_mut();

            // create users each having 25 + i*10, e.g.
            // user 1: 35, user 2: 45, user 3: 55, etc...
            for i in 1..11 {
                let p = pr(i);
                let id = create_user(state, p);
                insert_balance(state, p, (i as u64 * 10) * 100);
                let user = state.users.get_mut(&id).unwrap();
                // we create the same amount of new and hard rewards so that we have both rewards and
                // balances after minting
                user.change_rewards(i as i64 * 10, "test");
            }

            // mint tokens
            state.mint();

            let post_id = Post::create(
                state,
                "Test".to_string(),
                &[],
                pr(1),
                0,
                None,
                None,
                Some(Extension::Poll(Poll {
                    options: vec!["A".into(), "B".into(), "C".into()],
                    deadline: 72,
                    ..Default::default()
                })),
            )
            .unwrap();

            let now = Post::mutate(state, &post_id, |post| {
                let mut votes = BTreeMap::new();
                votes.insert(0, vec![1, 2, 3].into_iter().collect());
                votes.insert(1, vec![4, 5, 6].into_iter().collect());
                votes.insert(2, vec![7, 8, 9].into_iter().collect());
                if let Some(Extension::Poll(poll)) = post.extension.as_mut() {
                    poll.votes = votes;
                }
                Ok(post.timestamp())
            })
            .unwrap();
            assert_eq!(state.pending_polls.len(), 1);
            state.conclude_polls(now + 24 * HOUR);
            assert_eq!(state.pending_polls.len(), 1);
            state.conclude_polls(now + 3 * 24 * HOUR);
            assert_eq!(state.pending_polls.len(), 0);
            if let Some(Extension::Poll(poll)) =
                Post::get(state, &post_id).unwrap().extension.as_ref()
            {
                // Here we can see that by rewards the difference is way smaller becasue values are
                // normalized by the square root.
                assert_eq!(*poll.weighted_by_tokens.get(&0).unwrap(), 9000);
                assert_eq!(*poll.weighted_by_tokens.get(&1).unwrap(), 18000);
                assert_eq!(*poll.weighted_by_tokens.get(&2).unwrap(), 27000);
            } else {
                panic!("should be a poll")
            }
        });
    }

    #[test]
    fn test_realm_whitelist() {
        STATE.with(|cell| {
            cell.replace(Default::default());
            let state = &mut *cell.borrow_mut();
            create_user(state, pr(0));
            create_user(state, pr(1));
            create_user(state, pr(2));
            let test_realm = Realm {
                whitelist: vec![1].into_iter().collect(),
                ..Default::default()
            };
            state.realms.insert("TEST".into(), test_realm);

            // Joining of public realms should always work
            for i in 0..2 {
                state
                    .principal_to_user_mut(pr(i))
                    .unwrap()
                    .realms
                    .push("TEST".into());
            }

            // This should fail, because white list is set
            for (i, result) in &[
                (
                    0,
                    Err("TEST realm is gated and you are not allowed to post to this realm".into()),
                ),
                (1, Ok(0)),
            ] {
                assert_eq!(
                    &Post::create(
                        state,
                        "test".to_string(),
                        &[],
                        pr(*i),
                        WEEK,
                        None,
                        Some("TEST".into()),
                        None,
                    ),
                    result
                );
            }
        })
    }

    #[test]
    fn test_realm_revenue() {
        STATE.with(|cell| {
            cell.replace(Default::default());
            let state = &mut *cell.borrow_mut();
            create_user(state, pr(0));
            create_user(state, pr(1));
            create_user(state, pr(2));
            let test_realm = Realm {
                controllers: [0, 1, 2].iter().copied().collect(),
                ..Default::default()
            };
            for i in 0..=2 {
                let user = state.principal_to_user_mut(pr(i)).unwrap();
                user.realms.push("TEST".into());
                user.change_credits(10000, CreditsDelta::Plus, "").unwrap();
            }
            state.realms.insert("TEST".into(), test_realm);
            for i in 0..100 {
                let post_id = Post::create(
                    state,
                    "test".to_string(),
                    &[],
                    pr(i % 2),
                    WEEK,
                    None,
                    Some("TEST".into()),
                    None,
                )
                .unwrap();
                assert!(state.react(pr((i + 1) % 2), post_id, 100, WEEK).is_ok());
            }

            assert_eq!(state.realms.values().next().unwrap().revenue, 200);
            assert_eq!(state.principal_to_user(pr(0)).unwrap().rewards(), 1000);
            assert_eq!(state.principal_to_user(pr(1)).unwrap().rewards(), 1000);
            assert_eq!(state.principal_to_user(pr(2)).unwrap().rewards(), 0);
            assert_eq!(state.burned_cycles, 500);
            state.distribute_realm_revenue(WEEK + WEEK / 2);
            assert_eq!(state.realms.values().next().unwrap().revenue, 0);
            let expected_revenue = (200 / 100 * CONFIG.realm_revenue_percentage / 2) as i64;
            assert_eq!(state.burned_cycles, 500 - 2 * expected_revenue);
            assert_eq!(
                state.principal_to_user(pr(0)).unwrap().rewards(),
                1000 + expected_revenue
            );
            assert_eq!(
                state.principal_to_user(pr(1)).unwrap().rewards(),
                1000 + expected_revenue
            );
            assert_eq!(state.principal_to_user(pr(2)).unwrap().rewards(), 0);
        })
    }

    #[test]
    fn test_realm_change() {
        STATE.with(|cell| {
            cell.replace(Default::default());
            let state = &mut *cell.borrow_mut();
            state.realms.insert("TEST".into(), Realm::default());
            state.realms.insert("TEST2".into(), Realm::default());

            create_user(state, pr(0));
            assert!(state.toggle_realm_membership(pr(0), "TEST".into()));
            assert_eq!(
                state
                    .users
                    .values()
                    .filter(|user| user.realms.contains(&"TEST".to_string()))
                    .count(),
                1
            );

            let post_id = Post::create(
                state,
                "Root".to_string(),
                &[],
                pr(0),
                0,
                None,
                Some("TEST".into()),
                None,
            )
            .unwrap();

            let comment_1_id = Post::create(
                state,
                "Comment 1".to_string(),
                &[],
                pr(0),
                0,
                Some(post_id),
                Some("TEST".into()),
                None,
            )
            .unwrap();

            Post::create(
                state,
                "Comment 2".to_string(),
                &[],
                pr(0),
                0,
                Some(comment_1_id),
                Some("TEST".into()),
                None,
            )
            .unwrap();

            assert_eq!(realm_posts(state, "TEST").len(), 3);
            assert_eq!(realm_posts(state, "TEST2").len(), 0);

            crate::post::change_realm(state, post_id, Some("TEST2".into()));

            assert_eq!(realm_posts(state, "TEST").len(), 0);
            assert_eq!(realm_posts(state, "TEST2").len(), 3);
        });
    }

    fn realm_posts(state: &State, name: &str) -> Vec<PostId> {
        state
            .last_posts(None, 0, 0, true)
            .filter(|post| post.realm.as_ref() == Some(&name.to_string()))
            .map(|post| post.id)
            .collect::<Vec<_>>()
    }

    #[test]
    fn test_post_deletion() {
        STATE.with(|cell| {
            cell.replace(Default::default());
            let state = &mut *cell.borrow_mut();

            let id = create_user_with_credits(state, pr(0), 2000);
            let user = state.users.get_mut(&id).unwrap();
            assert_eq!(user.rewards(), 0);
            let upvoter_id = create_user(state, pr(1));
            let user = state.users.get_mut(&upvoter_id).unwrap();
            let upvoter_credits = user.credits();
            user.change_rewards(1000, "test");
            let uid = create_user(state, pr(2));
            create_user(state, pr(3));
            state
                .users
                .get_mut(&uid)
                .unwrap()
                .change_rewards(1000, "test");

            let post_id =
                Post::create(state, "Test".to_string(), &[], pr(0), 0, None, None, None).unwrap();

            // Create 2 comments
            let mut comment_id = 0;
            for i in 1..=2 {
                comment_id = Post::create(
                    state,
                    "Comment".to_string(),
                    &[],
                    pr(i),
                    0,
                    Some(post_id),
                    None,
                    None,
                )
                .unwrap();
            }

            let leaf = Post::create(
                state,
                "Leaf".to_string(),
                &[],
                pr(0),
                0,
                Some(comment_id),
                None,
                None,
            )
            .unwrap();

            assert_eq!(Post::get(state, &post_id).unwrap().tree_size, 3);
            assert_eq!(Post::get(state, &comment_id).unwrap().tree_size, 1);
            assert_eq!(Post::get(state, &leaf).unwrap().tree_size, 0);

            // React from both users
            assert!(state.react(pr(1), post_id, 100, 0).is_ok());
            assert!(state.react(pr(2), post_id, 50, 0).is_ok());

            assert_eq!(
                state.users.get(&id).unwrap().rewards() as Credits,
                20 + 10 + 2 * CONFIG.response_reward
            );

            assert_eq!(
                state.users.get_mut(&upvoter_id).unwrap().credits(),
                // reward + fee + post creation
                upvoter_credits - 20 - 3 - 2
            );

            let versions = vec!["a".into()];
            assert_eq!(
                state.delete_post(pr(1), post_id, versions.clone()),
                Err("not authorized".into())
            );
            // the post was never edited, so it has exactly one version
            for versions in [vec![], vec!["a".into(), "b".into()]] {
                assert_eq!(
                    state.delete_post(pr(0), post_id, versions),
                    Err("wrong arguments".into())
                );
            }
            assert_eq!(
                state.delete_post(pr(0), post_id, vec!["a".repeat(CONFIG.max_post_length + 1)]),
                Err("wrong arguments".into())
            );

            state
                .charge(id, state.users.get(&id).unwrap().credits(), "")
                .unwrap();
            assert_eq!(
                state.delete_post(pr(0), post_id, versions.clone()),
                Err("not enough credits (this post requires 62 credits to be deleted)".into())
            );

            state
                .users
                .get_mut(&id)
                .unwrap()
                .change_credits(1000, CreditsDelta::Plus, "")
                .unwrap();

            assert_eq!(&Post::get(state, &0).unwrap().body, "Test");
            assert_eq!(state.delete_post(pr(0), post_id, versions.clone()), Ok(()));
            assert_eq!(&Post::get(state, &0).unwrap().body, "");
            assert_eq!(Post::get(state, &0).unwrap().hashes.len(), versions.len());

            assert_eq!(
                state.users.get(&upvoter_id).unwrap().credits(),
                // reward received back
                upvoter_credits - 20 - 3 - 2 + 20
            );
            assert_eq!(state.users.get(&id).unwrap().rewards(), 0);

            assert_eq!(
                state.react(pr(1), post_id, 1, 0),
                Err("post deleted".into())
            );
            assert_eq!(
                state.delete_post(pr(0), post_id, versions),
                Err("post already deleted".into())
            );
        });
    }

    #[test]
    fn test_images_of_deleted_posts() {
        use storage::tests::scheduled;
        STATE.with(|cell| {
            cell.replace(Default::default());
            let state = &mut *cell.borrow_mut();
            for i in 0..8 {
                let id = create_user(state, pr(i));
                insert_balance(state, pr(i), 100 * token::base());
                state.users.get_mut(&id).unwrap().arbiter = i > 3;
            }
            let bucket = pr(100);
            state.storage.buckets.insert(bucket, 1000);

            let mut offset = 8;
            let mut post_with_images = |state: &mut State, ids: &[&str]| {
                let post_id =
                    Post::create(state, "Images".into(), &[], pr(1), 0, None, None, None).unwrap();
                for id in ids {
                    state
                        .add_file(&post_id, format!("{}@{}", id, bucket), (offset, 100))
                        .unwrap();
                    offset += 100;
                }
                post_id
            };
            let files = |state: &State, post_id| Post::get(state, &post_id).unwrap().files.len();
            let vote = |state: &mut State, post_id, vote| {
                state
                    .report(pr(3), "post".into(), post_id, "reason".into())
                    .unwrap();
                for arbiter in 4..6 {
                    // the report is closed as soon as there are enough votes
                    let _ = state.vote_on_report(pr(arbiter), "post".into(), post_id, vote);
                }
                assert!(
                    Post::get(state, &post_id)
                        .unwrap()
                        .report
                        .as_ref()
                        .unwrap()
                        .closed
                );
            };

            let deleted = post_with_images(state, &["aaaaaaaa", "bbbbbbbb"]);
            let reported = post_with_images(state, &["aaaaaaaa"]);
            let untouched = post_with_images(state, &["aaaaaaaa"]);

            // The same image was stored three times, only the copies of the deleted post are erased.
            assert!(state
                .delete_post(pr(2), deleted, vec!["Images".into()])
                .is_err());
            assert!(scheduled(&state.storage).is_empty());
            state
                .delete_post(pr(1), deleted, vec!["Images".into()])
                .unwrap();
            assert_eq!(scheduled(&state.storage), vec![(8, 100), (108, 100)]);
            assert_eq!(files(state, deleted), 0);

            // A rejected report changes nothing.
            vote(state, reported, false);
            assert_eq!(files(state, reported), 1);
            assert_eq!(scheduled(&state.storage).len(), 2);

            // A confirmed report deletes the post.
            let reporter = state.principal_to_user_mut(pr(3)).unwrap();
            reporter.change_rewards(10_000, "");
            reporter
                .change_credits(10_000, CreditsDelta::Plus, "")
                .unwrap();
            vote(state, reported, true);
            assert_eq!(files(state, reported), 0);
            assert_eq!(
                scheduled(&state.storage),
                vec![(8, 100), (108, 100), (208, 100)]
            );
            assert_eq!(files(state, untouched), 1);

            // The post was deleted before its image was stored completely.
            state
                .add_file(&deleted, format!("cccccccc@{}", bucket), (408, 100))
                .unwrap();
            assert_eq!(files(state, deleted), 0);
            assert_eq!(scheduled(&state.storage).last(), Some(&(408, 100)));
        })
    }

    #[test]
    fn test_unused_avatars_are_erased() {
        use storage::tests::scheduled;
        STATE.with(|cell| {
            cell.replace(Default::default());
            let state = &mut *cell.borrow_mut();
            let id = create_user(state, pr(1));
            let poor = create_user_with_credits(state, pr(2), CONFIG.avatar_cost);
            let bucket = pr(100);
            state.storage.buckets.insert(bucket, 10_000);
            let avatar = |offset| (bucket.to_string(), offset, 100);
            let credits = |state: &State, id| state.users.get(&id).unwrap().credits();
            let current = |state: &State, id| state.users.get(&id).unwrap().avatar.clone();

            // The first avatar replaces nothing.
            let burned = state.burned_cycles;
            state.finish_avatar_update(pr(1), avatar(8)).unwrap();
            assert_eq!(current(state, id), Some(avatar(8)));
            assert_eq!(credits(state, id), 1000 - CONFIG.avatar_cost);
            assert_eq!(state.burned_cycles, burned + CONFIG.avatar_cost as i64);
            assert!(scheduled(&state.storage).is_empty());

            // The image of a post is never touched by any of the following.
            let post_id =
                Post::create(state, "Image".into(), &[], pr(1), 0, None, None, None).unwrap();
            state
                .add_file(&post_id, format!("aaaaaaaa@{}", bucket), (108, 100))
                .unwrap();

            // A new avatar: the old one is erased.
            state.finish_avatar_update(pr(1), avatar(208)).unwrap();
            assert_eq!(current(state, id), Some(avatar(208)));
            assert_eq!(scheduled(&state.storage), vec![(8, 100)]);

            // No avatar anymore: the last one is erased, and only once.
            state.remove_avatar(pr(1)).unwrap();
            assert_eq!(current(state, id), None);
            assert_eq!(scheduled(&state.storage), vec![(8, 100), (208, 100)]);
            state.remove_avatar(pr(1)).unwrap();
            assert_eq!(scheduled(&state.storage).len(), 2);

            // An avatar that was stored but can't be paid is erased, the old one stays.
            state.finish_avatar_update(pr(2), avatar(308)).unwrap();
            assert_eq!(credits(state, poor), 0);
            let burned = state.burned_cycles;
            assert!(state.finish_avatar_update(pr(2), avatar(408)).is_err());
            assert_eq!(current(state, poor), Some(avatar(308)));
            assert_eq!(credits(state, poor), 0);
            assert_eq!(state.burned_cycles, burned);
            assert_eq!(
                scheduled(&state.storage),
                vec![(8, 100), (208, 100), (408, 100)]
            );

            // The same for a caller without a user.
            assert!(state.finish_avatar_update(pr(3), avatar(508)).is_err());
            assert_eq!(scheduled(&state.storage).last(), Some(&(508, 100)));
            assert!(state.remove_avatar(pr(3)).is_err());
            assert_eq!(scheduled(&state.storage).len(), 4);

            // Nothing outside of our buckets is erased, and never the beginning of a bucket.
            for place in [(pr(101).to_string(), 608, 100), (bucket.to_string(), 0, 8)] {
                state.users.get_mut(&id).unwrap().avatar = Some(place);
                state.remove_avatar(pr(1)).unwrap();
                assert_eq!(current(state, id), None);
            }
            assert_eq!(scheduled(&state.storage).len(), 4);

            assert_eq!(Post::get(state, &post_id).unwrap().files.len(), 1);
            assert!(!scheduled(&state.storage).contains(&(108, 100)));
            assert_eq!(current(state, poor), Some(avatar(308)));
        })
    }

    #[test]
    fn test_post_deletion_refunds_everyone_or_nobody() {
        STATE.with(|cell| cell.replace(Default::default()));
        mutate(|state| {
            let author = create_user(state, pr(0));
            // The length is limited in characters, not in bytes.
            let body = "я".repeat(CONFIG.max_post_length);
            let post_id =
                Post::create(state, body.clone(), &[], pr(0), 0, None, None, None).unwrap();
            let fans = [1, 2, 3].map(|n| create_user(state, pr(n)));
            for n in 1..=3 {
                state.react(pr(n), post_id, 100, 0).unwrap();
            }
            let credits = |state: &State| fans.map(|id| state.users[&id].credits());
            let credits_before = credits(state);

            // This is enough for two refunds, but not for all of them.
            let costs = CONFIG.post_cost + 3 * 20;
            let user = state.users.get_mut(&author).unwrap();
            user.change_credits(user.credits() - costs + 1, CreditsDelta::Minus, "")
                .unwrap();
            assert_eq!(
                state.delete_post(pr(0), post_id, vec![body.clone()]),
                Err(format!(
                    "not enough credits (this post requires {} credits to be deleted)",
                    costs
                ))
            );
            assert_eq!(credits(state), credits_before);

            let user = state.users.get_mut(&author).unwrap();
            user.change_credits(1, CreditsDelta::Plus, "").unwrap();
            state.delete_post(pr(0), post_id, vec![body]).unwrap();
            assert_eq!(credits(state), credits_before.map(|credits| credits + 20));
            assert_eq!(state.users[&author].credits(), 0);
        });
    }

    #[test]
    fn test_drafts() {
        STATE.with(|cell| cell.replace(Default::default()));
        mutate(|state| {
            let id = create_user_with_credits(state, pr(0), 10000);
            let image = || ByteBuf::from(vec![1; 10]);

            assert_eq!(
                state.add_draft_blob(pr(0), "a".into(), image()),
                Err("no post data found".into())
            );
            assert_eq!(
                state.create_draft(pr(1), "test".into(), None, None, 0),
                Err("no user found".into())
            );
            for (body, realm, extension) in [
                ("x".repeat(CONFIG.max_post_length + 1), None, None),
                (
                    "x".into(),
                    Some("X".repeat(CONFIG.max_realm_name + 1)),
                    None,
                ),
                ("x".into(), None, Some(ByteBuf::from(vec![1; 5000]))),
            ] {
                assert!(state
                    .create_draft(pr(0), body, realm, extension, 0)
                    .is_err());
                assert!(state.users[&id].draft.is_none());
            }

            // Repeated images are ignored
            let body = "я".repeat(CONFIG.max_post_length);
            state
                .create_draft(pr(0), body.clone(), None, None, 0)
                .unwrap();
            for image_id in ["a", "b", "a"] {
                state
                    .add_draft_blob(pr(0), image_id.into(), image())
                    .unwrap();
            }
            let draft = state.take_draft(pr(0)).unwrap();
            assert_eq!(draft.body, body);
            assert_eq!(draft.blobs.len(), 2);
            assert!(state.take_draft(pr(0)).is_none());

            // Invalid images, too many images and missing credits delete the draft
            for (image_id, image) in [
                ("a/b".to_string(), image()),
                ("".to_string(), image()),
                ("123456789".to_string(), image()),
                ("a".to_string(), ByteBuf::new()),
                (
                    "a".to_string(),
                    ByteBuf::from(vec![1; CONFIG.max_blob_size_bytes + 1]),
                ),
            ] {
                state
                    .create_draft(pr(0), "test".into(), None, None, 0)
                    .unwrap();
                assert_eq!(
                    state.add_draft_blob(pr(0), image_id, image),
                    Err("invalid image".into())
                );
                assert!(state.take_draft(pr(0)).is_none());
            }

            state
                .create_draft(pr(0), "test".into(), None, None, 0)
                .unwrap();
            for i in 0..Draft::MAX_BLOBS {
                state.add_draft_blob(pr(0), i.to_string(), image()).unwrap();
            }
            assert_eq!(
                state.add_draft_blob(pr(0), "a".into(), image()),
                Err("a post can't have more than 30 images".into())
            );
            assert!(state.take_draft(pr(0)).is_none());

            create_user_with_credits(state, pr(1), CONFIG.blob_cost);
            state
                .create_draft(pr(1), "test".into(), None, None, 0)
                .unwrap();
            state.add_draft_blob(pr(1), "a".into(), image()).unwrap();
            assert_eq!(
                state.add_draft_blob(pr(1), "b".into(), image()),
                Err("not enough credits".into())
            );
            assert!(state.take_draft(pr(1)).is_none());

            // Nobody can keep the data in the heap forever
            state
                .create_draft(pr(0), "old".into(), None, None, 0)
                .unwrap();
            state
                .create_draft(pr(1), "new".into(), None, None, HOUR)
                .unwrap();
            state.delete_old_drafts(HOUR + 1);
            assert!(state.take_draft(pr(0)).is_none());
            assert!(state.take_draft(pr(1)).is_some());
        });
    }

    #[test]
    fn test_text_limits() {
        assert_eq!(shorten("", 3), "");
        assert_eq!(shorten("abc", 3), "abc");
        assert_eq!(shorten("яяяя", 3), "яяя…");
        assert_eq!(shorten("👍🏽👍🏽", 1), "👍…");

        STATE.with(|cell| cell.replace(Default::default()));
        mutate(|state| {
            let id = create_user(state, pr(0));
            let text = "я".repeat(5000);
            state.logger.info(&text);
            let user = state.users.get_mut(&id).unwrap();
            user.change_credits(1, CreditsDelta::Plus, &text).unwrap();
            user.change_rewards(1, &text);
            user.notify(&text);
            user.notify_about_post(&text, 0);

            let expected = format!("{}…", "я".repeat(1000));
            assert_eq!(
                state.logger.events["INFO"].last().unwrap().message,
                expected
            );
            let user = &state.users[&id];
            assert_eq!(user.accounting[0].3, expected);
            assert_eq!(user.accounting[1].3, expected);
            let messages = user
                .notifications
                .values()
                .rev()
                .take(2)
                .map(|(notification, _)| match notification {
                    Notification::Generic(message) | Notification::NewPost(message, _) => message,
                    _ => panic!("unexpected notification"),
                })
                .collect::<Vec<_>>();
            assert_eq!(messages, [&expected, &expected]);
        });
    }

    #[test]
    fn test_offsets_are_limited() {
        STATE.with(|cell| cell.replace(Default::default()));
        mutate(|state| {
            state.memory.init_test_api();
            create_user(state, pr(0));
            for i in 0..3 {
                Post::create(state, format!("{}", i), &[], pr(0), 0, None, None, None).unwrap();
            }
            // The offset is a post of the feed.
            for (offset, ids) in [
                (0, vec![2, 1, 0]),
                (1, vec![1, 0]),
                (2, vec![2, 1, 0]),
                (3, vec![2, 1, 0]),
                (u64::MAX, vec![2, 1, 0]),
            ] {
                assert_eq!(
                    state
                        .last_posts(None, offset, 0, true)
                        .map(|post| post.id)
                        .collect::<Vec<_>>(),
                    ids
                );
            }
        });
    }

    /// Reads a feed the way the page does it: either by page number, or from the last post on.
    fn read_feed<'a>(
        by_page: bool,
        load: impl Fn(PostId) -> Box<dyn Iterator<Item = &'a Post> + 'a>,
    ) -> Vec<PostId> {
        let size = CONFIG.feed_page_size;
        let mut shown: Vec<PostId> = Vec::new();
        for page in 0.. {
            let offset = match (by_page, shown.first(), shown.last()) {
                (true, Some(first), _) => *first,
                (false, _, Some(last)) => *last,
                _ => 0,
            };
            let ids = load(offset)
                .skip(if by_page { page * size } else { 0 })
                .take(size)
                .map(|post| post.id)
                .collect::<Vec<_>>();
            let full = ids.len() >= size;
            if by_page {
                assert!(ids.iter().all(|id| !shown.contains(id)));
            }
            let last = shown.last().copied();
            shown.extend(ids.into_iter().filter(|id| last != Some(*id)));
            if !full || shown.last() == Some(&0) {
                break;
            }
        }
        shown
    }

    #[test]
    fn test_feeds_have_no_gaps() {
        STATE.with(|cell| cell.replace(Default::default()));
        mutate(|state| {
            state.memory.init_test_api();
            state.realms.insert("TEST".into(), Realm::default());
            state.realms.insert("OTHER".into(), Realm::default());
            let reader = create_user(state, pr(0));
            for i in 1..4 {
                create_user_with_credits(state, pr(i), 5000);
            }
            for i in 0..3 {
                assert!(state.toggle_realm_membership(pr(i), "TEST".into()));
            }
            assert!(state.toggle_realm_membership(pr(3), "OTHER".into()));
            // Every fifth post is from the user that will be muted.
            for i in 0..100u64 {
                let author = if i % 5 == 0 { pr(2) } else { pr(1) };
                let body = format!("{} #Tag", i);
                Post::create(state, body, &[], author, 0, None, Some("TEST".into()), None).unwrap();
            }
            Post::create(
                state,
                "x".into(),
                &[],
                pr(3),
                0,
                None,
                Some("OTHER".into()),
                None,
            )
            .unwrap();
            // Only a few posts are left in the heap.
            post::archive_cold_posts(state, 10).unwrap();
            let muted = state.principal_to_user(pr(2)).unwrap().id;
            let user = state.principal_to_user_mut(pr(0)).unwrap();
            user.toggle_filter("user".into(), muted.to_string())
                .unwrap();
            user.toggle_following_feed(vec!["tag".into()]).unwrap();
            user.show_posts_in_realms = true;

            let expected = (0..100).rev().filter(|i| i % 5 != 0).collect::<Vec<_>>();
            let state = &*state;
            let user = &state.users[&reader];
            for by_page in [true, false] {
                assert_eq!(
                    read_feed(by_page, |offset| {
                        let wanted = user.tab_filter(state, None);
                        Box::new(
                            state
                                .realms_posts(pr(0), offset)
                                .filter(move |post| wanted(post)),
                        )
                    }),
                    expected
                );
                assert_eq!(
                    read_feed(by_page, |offset| {
                        let wanted = user.tab_filter(state, Some(&"TEST".to_string()));
                        Box::new(
                            state
                                .last_posts(Some("TEST".into()), offset, 0, false)
                                .filter(move |post| wanted(post)),
                        )
                    }),
                    expected
                );
                assert_eq!(
                    read_feed(by_page, |offset| {
                        let wanted = user.tab_filter(state, None);
                        Box::new(
                            state
                                .posts_by_tags(None, vec!["TAG".into()], vec![], offset)
                                .filter(move |post| wanted(post)),
                        )
                    }),
                    expected
                );
            }
            // This one cuts its pages itself.
            for by_page in [true, false] {
                let mut shown: Vec<PostId> = vec![];
                for page in 0..4 {
                    let (page, offset) = match (by_page, shown.first(), shown.last()) {
                        (true, Some(first), _) => (page, *first),
                        (false, _, Some(last)) => (0, *last),
                        _ => (0, 0),
                    };
                    for post in user.personal_feed(state, page, offset) {
                        if !shown.contains(&post.id) {
                            shown.push(post.id);
                        }
                    }
                }
                assert_eq!(shown, expected);
            }
            // Trending goes on with older posts and doesn't need an offset.
            assert_eq!(
                read_feed(true, |_| state.hot_posts(
                    Some("TEST".into()),
                    100 * WEEK,
                    user.tab_filter(state, Some(&"TEST".to_string()))
                )),
                expected
            );
        });
    }

    #[test]
    fn test_hot_posts() {
        STATE.with(|cell| cell.replace(Default::default()));
        mutate(|state| {
            state.memory.init_test_api();
            state.realms.insert("TEST".into(), Realm::default());
            create_user(state, pr(0));
            let fan = create_user(state, pr(1));
            assert!(state.toggle_realm_membership(pr(0), "TEST".into()));
            for i in 0..8 {
                let timestamp = if i < 5 { WEEK } else { 10 * WEEK - DAY };
                Post::create(
                    state,
                    i.to_string(),
                    &[],
                    pr(0),
                    timestamp,
                    None,
                    Some("TEST".into()),
                    None,
                )
                .unwrap();
            }
            for id in [1, 5] {
                Post::mutate(state, &id, |post| {
                    post.make_hot(fan, 10_000);
                    Ok(())
                })
                .unwrap();
            }
            let hot = |state: &State, realm: Option<&str>| {
                state
                    .hot_posts(realm.map(|name| name.to_string()), 10 * WEEK, |_| true)
                    .map(|post| post.id)
                    .collect::<Vec<_>>()
            };
            // The hot post comes first and all others follow from the newest on, older ones only in
            // the realm.
            assert_eq!(hot(state, None), [5, 7, 6]);
            assert_eq!(hot(state, Some("TEST")), [5, 7, 6, 4, 3, 2, 1, 0]);
            assert!(hot(state, Some("UNKNOWN")).is_empty());
            // A post that was moved into the realm is at the end of its list.
            post::change_realm(state, 0, None);
            post::change_realm(state, 0, Some("TEST".into()));
            assert_eq!(state.realms["TEST"].posts.last(), Some(&0));
            assert_eq!(hot(state, Some("TEST")), [5, 7, 6, 4, 3, 2, 1, 0]);
            for (offset, ids) in [
                (0, vec![7, 6, 5, 4, 3, 2, 1, 0]),
                (2, vec![2, 1, 0]),
                (0, vec![7, 6, 5, 4, 3, 2, 1, 0]),
            ] {
                assert_eq!(
                    state
                        .last_posts(Some("TEST".into()), offset, 0, false)
                        .map(|post| post.id)
                        .collect::<Vec<_>>(),
                    ids
                );
            }
            assert_eq!(
                state
                    .realms_posts(pr(0), 0)
                    .map(|post| post.id)
                    .collect::<Vec<_>>(),
                [7, 6, 5, 4, 3, 2, 1, 0]
            );
        });
    }

    #[test]
    fn test_hashtags_ignore_capitals() {
        STATE.with(|cell| cell.replace(Default::default()));
        mutate(|state| {
            state.memory.init_test_api();
            state.realms.insert("TEST".into(), Realm::default());
            create_user(state, pr(0));
            let fan = create_user(state, pr(1));
            assert!(state.toggle_realm_membership(pr(0), "TEST".into()));
            for (body, realm) in [
                ("a #Foo b", Some("TEST".to_string())),
                ("#foo #FOO", None),
                ("buy $Foo", Some("TEST".to_string())),
                ("#food", None),
                ("foo", None),
            ] {
                Post::create(state, body.into(), &[], pr(0), 0, None, realm, None).unwrap();
            }
            let found = |state: &State, query: &str| {
                search::search(state, query.into())
                    .into_iter()
                    .map(|result| {
                        assert!(!result.relevant.is_empty());
                        result.id
                    })
                    .collect::<Vec<_>>()
            };
            assert_eq!(found(state, "#foo"), [2, 1, 0]);
            assert_eq!(found(state, "#FOO"), [2, 1, 0]);
            assert_eq!(found(state, "#food"), [3]);

            // Only discussions count for the tag cloud.
            assert!(state.recent_tags(None, 10).is_empty());
            for id in 0..5 {
                Post::mutate(state, &id, |post| {
                    post.reactions.insert(1, BTreeSet::from([fan]));
                    Ok(())
                })
                .unwrap();
            }
            assert_eq!(state.recent_tags(None, 10), [("Foo".to_string(), 3)]);
            assert_eq!(
                state.recent_tags(Some("TEST".into()), 10),
                [("Foo".to_string(), 2)]
            );
            assert!(state.recent_tags(Some("OTHER".into()), 10).is_empty());

            // The same hashtag is paid once per post.
            state.tag_subscribers.insert("foo".into(), 3);
            let cost = |tags: &[&str]| {
                let tags = tags.iter().map(|tag| tag.to_string()).collect::<Vec<_>>();
                state.tags_cost(Box::new(tags.iter()))
            };
            assert_eq!(cost(&["Foo", "foo", "FOO"]), 3);
            assert_eq!(cost(&["bar"]), 0);
            let post = Post::get(state, &1).unwrap();
            assert_eq!(post.costs(state, 0), CONFIG.post_cost + 3);
        });
    }

    #[actix_rt::test]
    async fn test_realms() {
        let (p1, realm_name) = STATE.with(|cell| {
            cell.replace(Default::default());
            let state = &mut *cell.borrow_mut();
            let p0 = pr(0);
            let p1 = pr(1);
            let _u0 = create_user_with_params(state, p0, "user1", 1000);
            let _u1 = create_user_with_params(state, p1, "user2", 1000);

            let user1 = state.users.get_mut(&_u1).unwrap();
            assert_eq!(user1.credits(), 1000);
            user1.change_credits(500, CreditsDelta::Minus, "").unwrap();
            assert_eq!(user1.credits(), 500);

            let name = "CRUMBDAO".to_string();
            let controllers: BTreeSet<_> = vec![_u0].into_iter().collect();

            // simple creation and description change edge cases
            assert_eq!(
                create_realm(state, pr(2), name.clone(),),
                Err("no user found".to_string())
            );

            assert_eq!(
                create_realm(state, p1, name.clone(),),
                Err(
                    "couldn't charge 1000 credits for realm creation: not enough credits"
                        .to_string()
                )
            );

            assert_eq!(
                create_realm(
                    state,
                    p0,
                    "THIS_NAME_IS_IMPOSSIBLY_LONG_AND_WILL_NOT_WORK".to_string()
                ),
                Err("realm name too long".to_string())
            );

            assert_eq!(
                state.create_realm(p0, name.clone(), Realm::default()),
                Err("no controllers specified".to_string())
            );

            assert_eq!(
                create_realm(state, p0, "TEST NAME".to_string(),),
                Err("realm name should be an alpha-numeric string".to_string(),)
            );

            assert_eq!(create_realm(state, p0, name.clone(),), Ok(()));

            let user0 = state.users.get_mut(&_u0).unwrap();
            user0.change_credits(1000, CreditsDelta::Plus, "").unwrap();

            assert_eq!(
                create_realm(state, p0, name.clone(),),
                Err("realm name taken".to_string())
            );

            assert_eq!(
                state.realms.get(&name).unwrap().description,
                "Test description".to_string()
            );

            let new_description = "New test description".to_string();

            assert_eq!(
                state.edit_realm(p0, name.clone(), Realm::default()),
                Err("no controllers specified".to_string())
            );

            assert_eq!(
                state.edit_realm(pr(2), name.clone(), Realm::default()),
                Err("no user found".to_string())
            );

            assert_eq!(
                state.edit_realm(p0, "WRONGNAME".to_string(), Realm::default()),
                Err("no realm found".to_string())
            );

            assert_eq!(
                state.edit_realm(p1, name.clone(), Realm::default()),
                Err("not authorized".to_string())
            );

            let realm = Realm {
                controllers,
                description: "New test description".into(),
                ..Default::default()
            };
            assert_eq!(state.edit_realm(p0, name.clone(), realm), Ok(()));

            assert_eq!(
                state.realms.get(&name).unwrap().description,
                new_description
            );

            // wrong user and wrong realm joining
            assert!(!state.toggle_realm_membership(pr(2), name.clone()));
            assert!(!state.toggle_realm_membership(p1, "WRONGNAME".to_string()));

            assert!(state.toggle_realm_membership(p1, name.clone()));
            assert!(state.users.get(&_u1).unwrap().realms.contains(&name));
            assert_eq!(state.realms.get(&name).unwrap().num_members, 1);

            // creating a post in a realm
            let post_id = Post::create(
                state,
                "Realm post".to_string(),
                &[],
                p1,
                0,
                None,
                Some(name.clone()),
                None,
            )
            .unwrap();
            assert_eq!(state.realms.get(&name).unwrap().posts.len(), 1);

            assert_eq!(
                Post::get(state, &post_id).unwrap().realm,
                Some(name.clone())
            );
            assert!(realm_posts(state, &name).contains(&post_id));

            // Posting without realm creates the post in the global realm
            let post_id = Post::create(
                state,
                "Realm post".to_string(),
                &[],
                p1,
                0,
                None,
                None,
                None,
            )
            .unwrap();

            assert_eq!(Post::get(state, &post_id).unwrap().realm, None,);

            // comments are possible even if user is not in the realm
            assert_eq!(
                Post::create(
                    state,
                    "comment".to_string(),
                    &[],
                    p0,
                    0,
                    Some(0),
                    None,
                    None
                ),
                Ok(2)
            );

            assert!(state.toggle_realm_membership(p0, name.clone()));
            assert_eq!(state.realms.get(&name).unwrap().num_members, 2);

            assert_eq!(
                Post::create(
                    state,
                    "comment".to_string(),
                    &[],
                    p0,
                    0,
                    Some(0),
                    None,
                    None
                ),
                Ok(3)
            );

            assert!(realm_posts(state, &name).contains(&2));

            // Create post without a realm

            let post_id = Post::create(
                state,
                "No realm post".to_string(),
                &[],
                p1,
                0,
                None,
                None,
                None,
            )
            .unwrap();
            let comment_id = Post::create(
                state,
                "comment".to_string(),
                &[],
                p0,
                0,
                Some(post_id),
                None,
                None,
            )
            .unwrap();

            assert_eq!(Post::get(state, &comment_id).unwrap().realm, None);

            // Creating post without entering the realm
            let realm_name = "NEW_REALM".to_string();
            assert_eq!(
                Post::create(
                    state,
                    "test".to_string(),
                    &[],
                    p0,
                    0,
                    None,
                    Some(realm_name.clone()),
                    None
                ),
                Err(format!("not a member of the realm {}", realm_name))
            );

            // create a new realm
            let user0 = state.users.get_mut(&_u0).unwrap();
            user0.change_credits(1000, CreditsDelta::Plus, "").unwrap();
            assert_eq!(create_realm(state, p0, realm_name.clone(),), Ok(()));

            // we still can't post into it, because we didn't join
            assert_eq!(
                Post::create(
                    state,
                    "test".to_string(),
                    &[],
                    p0,
                    0,
                    None,
                    Some(realm_name.clone()),
                    None
                ),
                Err(format!("not a member of the realm {}", realm_name))
            );

            // join the realm and create the post without entering
            assert!(state.toggle_realm_membership(p1, realm_name.clone()));
            assert!(state.users.get(&_u1).unwrap().realms.contains(&name));

            assert_eq!(state.realms.get(&realm_name).unwrap().num_members, 1);
            assert_eq!(state.realms.get(&realm_name).unwrap().posts.len(), 0);

            assert_eq!(
                Post::create(
                    state,
                    "test".to_string(),
                    &[],
                    p1,
                    0,
                    None,
                    Some(realm_name.clone()),
                    None
                ),
                Ok(6)
            );
            assert_eq!(state.realms.get(&realm_name).unwrap().posts.len(), 1);

            assert!(state
                .users
                .get(&_u1)
                .unwrap()
                .realms
                .contains(&"CRUMBDAO".to_string()));
            (p1, realm_name)
        });

        // Move the post to non-joined realm
        assert_eq!(
            Post::edit(
                6,
                "changed".to_string(),
                vec![],
                "".to_string(),
                Some("CRUMBDAO_X".to_string()),
                p1,
                time(),
            )
            .await,
            Err("you're not in the realm".into()),
        );

        read(|state| {
            assert_eq!(Post::get(state, &6).unwrap().realm, Some(realm_name));
            assert_eq!(state.realms.get("CRUMBDAO").unwrap().posts.len(), 1);
        });
        assert_eq!(
            Post::edit(
                6,
                "changed".to_string(),
                vec![],
                "".to_string(),
                Some("CRUMBDAO".to_string()),
                p1,
                time(),
            )
            .await,
            Ok(())
        );

        read(|state| {
            assert_eq!(state.realms.get("NEW_REALM").unwrap().posts.len(), 0);
            assert_eq!(state.realms.get("CRUMBDAO").unwrap().posts.len(), 2);
            assert_eq!(
                Post::get(state, &6).unwrap().realm,
                Some("CRUMBDAO".to_string())
            );
        });
    }

    #[test]
    fn test_covered_by_feed() {
        let m = |v: Vec<&str>| v.into_iter().map(|v| v.to_string()).collect();
        let tests = [
            (
                vec![m(vec!["tag1", "tag2"]), m(vec!["tag2", "tag3"])],
                m(vec!["tag1"]),
                true,
                None,
            ),
            (
                vec![m(vec!["tag1", "tag2"]), m(vec!["tag2", "tag3"])],
                m(vec!["tag1", "tag2"]),
                false,
                Some(0),
            ),
            (
                vec![m(vec!["tag1", "tag2"]), m(vec!["tag2", "tag3"])],
                m(vec!["tag1", "tag2"]),
                true,
                Some(0),
            ),
            (
                vec![m(vec!["tag1", "tag2"]), m(vec!["tag2", "tag3"])],
                m(vec!["tag1", "tag2", "tag3"]),
                true,
                None,
            ),
            (
                vec![m(vec!["tag1", "tag2"]), m(vec!["tag2", "tag3"])],
                m(vec!["tag1", "tag2", "tag3"]),
                false,
                Some(0),
            ),
            (
                vec![m(vec!["tag1", "tag2"]), m(vec!["tag2", "tag3"])],
                m(vec!["tagX", "tag2", "tag3"]),
                false,
                Some(1),
            ),
        ];

        for (i, t) in tests.iter().enumerate() {
            let (feeds, tags, strict, result) = t;
            if covered_by_feeds(feeds, tags, *strict) != *result {
                panic!("Test {} failed", i)
            }
        }
    }

    #[test]
    fn test_user_by_handle() {
        STATE.with(|cell| {
            cell.replace(Default::default());
            let state = &mut *cell.borrow_mut();

            let u1 = create_user_with_params(state, pr(0), "user1", 1000);
            let u2 = create_user_with_params(state, pr(1), "user2", 1000);
            let u3 = create_user_with_params(state, pr(2), "user3", 1000);
            let cold_wallet = pr(254);
            state.expect_cold_wallet(pr(1), cold_wallet).unwrap();
            state.link_cold_wallet(cold_wallet, u2).unwrap();

            assert_eq!(state.user("user1").unwrap().id, u1);
            assert_eq!(state.user("0").unwrap().id, u1);
            assert_eq!(state.user("user2").unwrap().id, u2);
            assert_eq!(state.user("1").unwrap().id, u2);
            assert_eq!(state.user("user3").unwrap().id, u3);
            assert_eq!(state.user("2").unwrap().id, u3);
            assert!(state.user("user22").is_none());
            assert_eq!(state.user("USER3").unwrap().id, u3);
            assert_eq!(state.user(&pr(2).to_text()).unwrap().id, u3);
            assert_eq!(state.user(&cold_wallet.to_text()).unwrap().id, u2);
            // The longest principals are found, longer handles are not even looked up
            let long_principal = Principal::from_slice(&[7; 29]);
            assert_eq!(long_principal.to_text().len(), MAX_USER_HANDLE_LENGTH);
            let u4 = create_user_with_params(state, long_principal, "user4", 1000);
            assert_eq!(state.user(&long_principal.to_text()).unwrap().id, u4);
            assert!(state
                .user(&"a".repeat(MAX_USER_HANDLE_LENGTH + 1))
                .is_none());
            assert!(state.user(&"é".repeat(8000)).is_none());
        });
    }

    #[test]
    fn test_realm_validation() {
        let realm = |label_color: &str, theme: &str, controllers: u64| Realm {
            label_color: label_color.into(),
            theme: theme.into(),
            controllers: (0..controllers).collect(),
            ..Default::default()
        };
        for (label_color, theme) in [
            ("", ""),
            ("#fff", "{}"),
            (
                "#FFCE56",
                r##"{"text":"#EDF0EF","background":"#1c3239","code":"White","clickable":"#FF6B47","accent":"MediumSeaGreen"}"##,
            ),
            (
                "White",
                r#"{"background":"black","light_factor":5,"dark_factor":-5.5}"#,
            ),
        ] {
            assert_eq!(realm(label_color, theme, 25).validate(), Ok(()));
        }
        for label_color in [
            "#",
            "#ff",
            "#ggg",
            "#fff;}",
            "red;",
            "re d",
            "url(x)",
            "#123456789",
        ] {
            assert!(realm(label_color, "", 1).validate().is_err());
        }
        for theme in [
            "red",
            "null",
            "[]",
            r#"["red"]"#,
            r#"{"text":"red"#,
            r#"{"text":null}"#,
            r#"{"text":""}"#,
            r#"{"text":{"a":"red"}}"#,
            r#"{"text":"red; } body { display: none"}"#,
            r#"{"text":"red","unknown":"url(https://example.com)"}"#,
            r##"{"text":"#12345g"}"##,
            r##"{"text":"\u0023fff;"}"##,
        ] {
            assert!(realm("", theme, 1).validate().is_err(), "{}", theme);
        }
        assert!(realm("", "", 26).validate().is_err());

        // The site checks the size of the image, but we get its base64 code
        use base64::{engine::general_purpose, Engine as _};
        let logo = |size: usize| Realm {
            logo: general_purpose::STANDARD.encode(vec![0; size]),
            ..Default::default()
        };
        assert_eq!(logo(CONFIG.max_realm_logo_len).validate(), Ok(()));
        assert!(logo(CONFIG.max_realm_logo_len + 3).validate().is_err());
    }

    #[test]
    fn test_tokens_received_before_joining() {
        STATE.with(|cell| cell.replace(Default::default()));
        mutate(|state| {
            insert_balance(state, pr(1), 777);
            let id = create_user(state, pr(1));
            assert_eq!(state.users[&id].total_balance(), 777);
            let id = create_user(state, pr(2));
            assert_eq!(state.users[&id].total_balance(), 0);
        })
    }

    #[test]
    fn test_dao_realm_protection() {
        STATE.with(|cell| cell.replace(Default::default()));
        mutate(|state| {
            let dao = || CONFIG.dao_realm.to_string();
            for i in 0..3 {
                create_user(state, pr(i));
            }
            let (arbiter, user) = (1, 2);
            state.users.get_mut(&arbiter).unwrap().arbiter = true;
            for name in [dao(), "TEST".into()] {
                let realm = Realm {
                    cleanup_penalty: 100,
                    controllers: vec![arbiter].into_iter().collect(),
                    ..Default::default()
                };
                state.realms.insert(name, realm);
            }
            for realm in [dao(), "TEST".into()] {
                assert!(state.toggle_realm_membership(pr(2), realm));
            }
            let realm = |controllers: &[UserId]| Realm {
                controllers: controllers.iter().copied().collect(),
                ..Default::default()
            };

            // The DAO realm can't be changed by its controllers
            assert_eq!(
                state.edit_realm(pr(1), dao(), realm(&[arbiter])),
                Err("the settings of this realm can't be changed".into())
            );
            assert_eq!(
                state.edit_realm(pr(1), "TEST".into(), realm(&[arbiter, 777])),
                Err("controller not found".into())
            );

            let mut create = |realm: String| {
                Post::create(state, "test".into(), &[], pr(2), 0, None, Some(realm), None).unwrap()
            };
            let (dao_post, post) = (create(dao()), create("TEST".into()));
            let proposal_id =
                proposals::propose(state, pr(1), "test".into(), Default::default(), 0).unwrap();
            let proposal_post = state.proposals[proposal_id as usize].post_id;
            let (rewards, credits) = (state.users[&user].rewards(), state.users[&user].credits());

            assert_eq!(
                state.clean_up_realm(pr(1), proposal_post, "spam".into()),
                Err("proposals cannot be moved out of this realm".into())
            );
            assert_eq!(
                state.clean_up_realm(pr(1), dao_post, "x".repeat(3001)),
                Err("reason too long".into())
            );
            // Moving posts out of the DAO realm costs nothing, in other realms there is a penalty
            state
                .clean_up_realm(pr(1), dao_post, "off topic".into())
                .unwrap();
            assert_eq!(Post::get(state, &dao_post).unwrap().realm, None);
            assert_eq!(state.users[&user].rewards(), rewards);
            assert_eq!(state.users[&user].credits(), credits);
            state.clean_up_realm(pr(1), post, "x".repeat(3000)).unwrap();
            assert_eq!(state.users[&user].rewards(), rewards - 100);
            assert_eq!(state.users[&user].credits(), credits - 100);
            // This is a penalty, but it must not freeze any tokens
            let user = &state.users[&user];
            assert!(!user.frozen());
            assert!(user
                .accounting
                .iter()
                .all(|(_, _, _, log)| log.chars().count() <= MAX_LOG_LENGTH + 1));
        })
    }

    #[test]
    fn test_emergency_release_votes() {
        STATE.with(|cell| cell.replace(Default::default()));
        mutate(|state| {
            for i in 0..3 {
                create_user(state, pr(i));
            }
            insert_balance(state, pr(0), 60);
            insert_balance(state, pr(1), 40);
            insert_balance(state, pr(2), 1000);
            for id in 0..3 {
                state.users.get_mut(&id).unwrap().last_activity = 0;
            }
            state.emergency_votes.insert(pr(0), 60);
            assert!(!state.emergency_release_approved());
            state.set_emergency_release(vec![1], 0);
            assert!(state.emergency_votes.is_empty());
            assert!(!state.emergency_release_approved());

            state.emergency_votes.insert(pr(2), 1000);
            assert_eq!(state.votes_for_emergency_release(), (1000, 1100));
            assert!(state.emergency_release_approved());
            assert!(state.voted_on_pending_proposal(pr(2)));

            // Votes of people without any other activity are a part of the total
            state.emergency_votes.clear();
            state.emergency_votes.insert(pr(0), 60);
            assert_eq!(state.votes_for_emergency_release(), (60, 1100));
            assert!(!state.emergency_release_approved());

            state.check_emergency_release(7 * DAY - 1);
            assert!(state.voted_on_pending_proposal(pr(0)));
            state.check_emergency_release(7 * DAY);
            assert!(state.emergency_binary.is_empty());
            assert!(!state.voted_on_pending_proposal(pr(0)));
        })
    }

    #[test]
    fn test_arbiters_control_dao_realm() {
        STATE.with(|cell| cell.replace(Default::default()));
        mutate(|state| {
            state
                .realms
                .insert(CONFIG.dao_realm.into(), Default::default());
            let now = CONFIG.min_arbiter_account_age_weeks as u64 * WEEK;
            for i in 0..100 {
                let id = create_user(state, pr(i));
                insert_balance(state, pr(i), 1000 - i as Token);
                let user = state.users.get_mut(&id).unwrap();
                user.active_weeks = CONFIG.min_arbiter_activity_weeks as u32;
                user.last_activity = now;
            }
            let controllers = |state: &State| {
                let controllers = &state.realms[CONFIG.dao_realm].controllers;
                for user in state.users.values() {
                    assert_eq!(
                        user.controlled_realms.contains(CONFIG.dao_realm),
                        controllers.contains(&user.id)
                    );
                }
                controllers.iter().copied().collect::<Vec<_>>()
            };
            state.recompute_arbiters(now);
            assert_eq!(controllers(state), vec![0, 1, 2]);

            // These two have lost the role without an election
            let realm = state.realms.get_mut(CONFIG.dao_realm).unwrap();
            realm.controllers.extend([50, 60]);
            state
                .users
                .get_mut(&50)
                .unwrap()
                .controlled_realms
                .insert(CONFIG.dao_realm.into());
            state.recompute_arbiters(now);
            assert_eq!(controllers(state), vec![0, 1, 2]);

            // Not interested in governance anymore
            let user = state.users.get_mut(&1).unwrap();
            user.governance = false;
            user.dev = true;
            state.dev_nominations.insert(
                1,
                DevNomination {
                    target: 1,
                    nominated_by: 0,
                    approved_by: vec![],
                    rejected_by: vec![],
                    timestamp: 0,
                },
            );
            state.recompute_arbiters(now);
            assert_eq!(controllers(state), vec![0, 2]);
            assert!(!state.users[&1].dev);
            assert!(state.dev_nominations.is_empty());
        })
    }

    #[test]
    fn test_dev_nominations_count_current_devs() {
        STATE.with(|cell| cell.replace(Default::default()));
        mutate(|state| {
            for i in 0..5 {
                let id = create_user(state, pr(i));
                let user = state.users.get_mut(&id).unwrap();
                user.arbiter = true;
                user.dev = i < 4;
            }
            state.nominate_dev(pr(1), 4, 0).unwrap();
            state.vote_on_dev_nomination(pr(2), 4, true).unwrap();
            assert!(!state.users[&4].dev);
            // Users 1 and 2 already voted, but aren't devs anymore
            for id in [1, 2] {
                state.users.get_mut(&id).unwrap().dev = false;
            }
            state.users.get_mut(&1).unwrap().dev = false;
            state.vote_on_dev_nomination(pr(3), 4, true).unwrap();
            assert!(!state.users[&4].dev);
            assert_eq!(state.dev_nominations.len(), 1);
            state.vote_on_dev_nomination(pr(0), 4, true).unwrap();
            assert!(state.users[&4].dev);
        })
    }

    #[test]
    fn test_create_realm_checks_controllers() {
        STATE.with(|cell| cell.replace(Default::default()));
        mutate(|state| {
            let u0 = create_user_with_credits(state, pr(0), 2000);
            let u1 = create_user(state, pr(1));
            let realm = |controllers: &[UserId]| Realm {
                description: "Test description".into(),
                controllers: controllers.iter().copied().collect(),
                ..Default::default()
            };
            let credits = state.users[&u0].credits();

            assert_eq!(
                state.create_realm(pr(0), "NEW".into(), realm(&[u1])),
                Err("the realm creator must be a controller".into())
            );
            assert_eq!(
                state.create_realm(pr(0), "NEW".into(), realm(&[u0, 999])),
                Err("controller not found".into())
            );
            // nothing was charged for rejected realms
            assert_eq!(state.users[&u0].credits(), credits);

            assert_eq!(
                state.create_realm(pr(0), "NEW".into(), realm(&[u0, u1])),
                Ok(())
            );
            for id in [u0, u1] {
                assert!(state.users[&id].controlled_realms.contains("NEW"));
            }
        });
    }

    #[test]
    fn test_create_realm_ignores_internal_fields() {
        STATE.with(|cell| cell.replace(Default::default()));
        mutate(|state| {
            let p = pr(0);
            let id = create_user_with_credits(state, p, 2000);
            let realm = Realm {
                description: "Test description".into(),
                controllers: BTreeSet::from([id]),
                adult_content: true,
                revenue: 1_000_000_000,
                num_members: 777,
                num_posts: 777,
                posts: vec![1, 2, 3],
                last_setting_update: u64::MAX,
                ..Default::default()
            };
            state.create_realm(p, "FAKE".into(), realm).unwrap();

            let realm = state.realms.get("FAKE").unwrap();
            assert_eq!(realm.revenue, 0);
            assert_eq!(realm.num_members, 0);
            assert_eq!(realm.num_posts, 0);
            assert!(realm.posts.is_empty());
            assert_eq!(realm.last_setting_update, 0);
            // user settings are kept
            assert_eq!(realm.description, "Test description");
            assert!(realm.controllers.contains(&id));
            assert!(realm.adult_content);

            let rewards = state.users.get(&id).unwrap().rewards();
            state.distribute_realm_revenue(0);
            assert_eq!(state.users.get(&id).unwrap().rewards(), rewards);
        });
    }

    #[test]
    fn test_inverse_filter() {
        STATE.with(|cell| cell.replace(Default::default()));

        mutate(|state| {
            // create a post author and one post for its principal
            let p = pr(0);
            let post_author_id = create_user_with_credits(state, p, 2000);

            assert!(create_realm(state, p, "TESTREALM".into(),).is_ok());
            state.toggle_realm_membership(p, "TESTREALM".into());
            let caller = pr(1);
            let _ = create_user(state, caller);

            let post_id = Post::create(
                state,
                "This is a post #abc".to_string(),
                &[],
                p,
                0,
                None,
                Some("TESTREALM".into()),
                None,
            )
            .unwrap();

            // without filters we see the new post
            let post_visible = |state: &State| {
                let wanted = state
                    .principal_to_user(caller)
                    .unwrap()
                    .tab_filter(state, None);
                let visible = state
                    .last_posts(None, 0, 0, true)
                    .filter(|post| wanted(post))
                    .any(|post| post.id == post_id);
                visible
            };
            assert!(post_visible(state));

            // after muting with a filter we don't see the post and see again after unmuting
            for (filter, value) in [
                ("user", format!("{}", post_author_id).as_str()),
                ("realm", "TESTREALM"),
                ("tag", "abc"),
            ]
            .iter()
            {
                state
                    .principal_to_user_mut(caller)
                    .unwrap()
                    .toggle_filter(filter.to_string(), value.to_string())
                    .unwrap();
                assert!(!post_visible(state));
                state
                    .principal_to_user_mut(caller)
                    .unwrap()
                    .toggle_filter(filter.to_string(), value.to_string())
                    .unwrap();
                assert!(post_visible(state));
            }
        });
    }

    #[test]
    fn test_personal_feed() {
        STATE.with(|cell| cell.replace(Default::default()));

        mutate(|state| {
            // create a post author and one post for its principal
            let p = pr(0);
            let post_author_id = create_user(state, p);
            let post_id = Post::create(
                state,
                "This is a #post with #tags".to_string(),
                &[],
                p,
                0,
                None,
                None,
                None,
            )
            .unwrap();

            // create a user and make sure his feed is empty
            let pr1 = pr(1);
            let user_id = create_user(state, pr1);
            assert!(state
                .user(&user_id.to_string())
                .unwrap()
                .personal_feed(state, 0, 0)
                .next()
                .is_none());

            // now we follow post_author_id
            let _user = state.users.get_mut(&user_id).unwrap();
            assert!(state.toggle_following_user(pr1, post_author_id));

            // make sure the feed contains exactly one post from post_author_id
            let feed = state
                .users
                .get(&user_id)
                .unwrap()
                .personal_feed(state, 0, 0)
                .map(|post| post.id)
                .collect::<Vec<_>>();
            assert_eq!(feed.len(), 1);
            assert!(feed.contains(&post_id));

            // now we follow a feed #post+#tags
            let user = state.users.get_mut(&user_id).unwrap();
            assert!(user
                .toggle_following_feed(
                    vec!["post".to_owned(), "tags".to_owned()]
                        .into_iter()
                        .collect()
                )
                .unwrap());

            // make sure the feed still contains the same post
            let feed = state
                .users
                .get(&user_id)
                .unwrap()
                .personal_feed(state, 0, 0)
                .map(|post| post.id)
                .collect::<Vec<_>>();
            assert_eq!(feed.len(), 1);
            assert!(feed.contains(&post_id));

            // now a different post with the same tags appears
            let p = pr(2);
            let _post_author_id = create_user(state, p);
            let post_id2 = Post::create(
                state,
                "This is a different #post, but with the same #tags and one #more".to_string(),
                &[],
                p,
                0,
                None,
                None,
                None,
            )
            .unwrap();

            // make sure the feed contains both posts
            let feed = state
                .users
                .get(&user_id)
                .unwrap()
                .personal_feed(state, 0, 0)
                .map(|post| post.id)
                .collect::<Vec<_>>();
            assert_eq!(feed.len(), 2);
            assert!(feed.contains(&post_id));
            assert!(feed.contains(&post_id2));

            // yet another post appears
            let p = pr(3);
            let _post_author_id = create_user(state, p);
            let post_id3 = Post::create(
                state,
                "Different #post, different #feed".to_string(),
                &[],
                p,
                0,
                None,
                None,
                None,
            )
            .unwrap();

            // make sure the feed contains the same old posts
            let feed = state
                .users
                .get(&user_id)
                .unwrap()
                .personal_feed(state, 0, 0)
                .map(|post| post.id)
                .collect::<Vec<_>>();
            assert_eq!(feed.len(), 2);
            assert!(feed.contains(&post_id));
            assert!(feed.contains(&post_id2));

            // now we follow a feed "post"
            let user = state.users.get_mut(&user_id).unwrap();
            let tags: Vec<_> = vec!["post".to_string()].into_iter().collect();
            assert!(user.toggle_following_feed(tags.clone()).unwrap());
            // make sure the feed contains the new post
            let feed = state
                .users
                .get(&user_id)
                .unwrap()
                .personal_feed(state, 0, 0)
                .map(|post| post.id)
                .collect::<Vec<_>>();
            assert_eq!(feed.len(), 3);
            assert!(feed.contains(&post_id));
            assert!(feed.contains(&post_id2));
            assert!(feed.contains(&post_id3));

            // Make sure we can unsubscribe and the feed gets back to 2 posts
            let user = state.users.get_mut(&user_id).unwrap();
            assert!(!user.toggle_following_feed(tags).unwrap());
            let feed = state
                .users
                .get(&user_id)
                .unwrap()
                .personal_feed(state, 0, 0)
                .map(|post| post.id)
                .collect::<Vec<_>>();
            assert_eq!(feed.len(), 2);
            assert!(feed.contains(&post_id));
            assert!(feed.contains(&post_id2));

            // testing inverse filters
            let user = state.users.get_mut(&user_id).unwrap();
            user.toggle_filter("tag".into(), "more".into()).unwrap();
            let feed = state
                .users
                .get(&user_id)
                .unwrap()
                .personal_feed(state, 0, 0)
                .map(|post| post.id)
                .collect::<Vec<_>>();
            assert!(feed.contains(&post_id));
            assert!(!feed.contains(&post_id2));
            let user = state.users.get_mut(&user_id).unwrap();
            user.toggle_filter("user".into(), "0".into()).unwrap();
            let feed = state
                .users
                .get(&user_id)
                .unwrap()
                .personal_feed(state, 0, 0)
                .map(|post| post.id)
                .collect::<Vec<_>>();
            assert!(!feed.contains(&post_id));
        });
    }

    #[test]
    fn test_clean_up() {
        STATE.with(|cell| cell.replace(Default::default()));
        mutate(|state| {
            let inactive_id1 = create_user_with_credits(state, pr(1), 1500);
            let inactive_id2 = create_user_with_credits(state, pr(2), 1100);
            let inactive_id3 = create_user_with_credits(state, pr(3), 180);
            let active_id = create_user_with_credits(state, pr(4), 1300);

            let user = state.users.get_mut(&inactive_id1).unwrap();
            user.change_rewards(25, "");
            assert_eq!(user.rewards(), 25);
            let user = state.users.get_mut(&active_id).unwrap();
            user.change_rewards(25, "");
            assert_eq!(user.rewards(), 25);
            let penalized_id = create_user_with_credits(state, pr(6), 180);
            let user = state.users.get_mut(&penalized_id).unwrap();
            user.change_rewards(-1000, "");

            let now = WEEK * 27;
            state.users.get_mut(&active_id).unwrap().last_activity = now;

            state.clean_up(now);
            state.charge_for_inactivity(now);

            let penalty = CONFIG.inactivity_penalty;

            // penalized
            let user = state.users.get_mut(&inactive_id1).unwrap();
            assert_eq!(user.credits(), 1500 - penalty);
            assert_eq!(user.rewards(), 0);
            // not penalized due to low balance, but rewards penalized
            let user = state.users.get_mut(&inactive_id2).unwrap();
            assert_eq!(user.credits(), 1055);
            assert_eq!(user.rewards(), 0);
            // penalized to the minimum balance
            let user = state.users.get_mut(&inactive_id3).unwrap();
            assert_eq!(user.credits(), penalty * 4);
            // Being inactive doesn't help against other penalties
            assert_eq!(state.users[&penalized_id].rewards(), -1000);
            // Active user not penalized
            let user = state.users.get_mut(&active_id).unwrap();
            assert_eq!(user.credits(), 1300);
            assert_eq!(user.rewards(), 25);

            // check rewards budgets
            for (id, rewards) in &[
                (inactive_id1, 100),
                (inactive_id2, 1000),
                (inactive_id3, 10000),
                (active_id, 20000),
            ] {
                let user = state.users.get_mut(id).unwrap();
                user.change_rewards(*rewards, "");
                user.take_paid_rewards(user.rewards().max(0) as Credits);
            }

            state.balances.insert(account(pr(5)), 20000000);
            assert_eq!(state.minting_ratio(), 4);

            state
                .users
                .get_mut(&inactive_id1)
                .unwrap()
                .karma_donations
                .insert(0, 1000);

            assert!(!state
                .users
                .get_mut(&inactive_id1)
                .unwrap()
                .karma_donations
                .is_empty());

            state.clean_up(WEEK);
        })
    }

    #[test]
    fn test_credits_accounting() {
        STATE.with(|cell| cell.replace(Default::default()));
        mutate(|state| {
            let p0 = pr(0);
            let post_author_id = create_user_with_credits(state, p0, 2000);
            let post_id =
                Post::create(state, "test".to_string(), &[], p0, 0, None, None, None).unwrap();
            let p = pr(1);
            let p2 = pr(2);
            let p3 = pr(3);

            let lurker_id = create_user(state, p);
            create_user(state, p2);
            create_user(state, p3);
            insert_balance(state, p3, 10 * token::base());
            let c = CONFIG;
            assert_eq!(state.burned_cycles as Credits, c.post_cost);
            // make author to a new user
            let author = state.users.get(&post_author_id).unwrap();
            let lurker = state.users.get(&lurker_id).unwrap();
            assert_eq!(author.credits(), 2 * c.credits_per_xdr - c.post_cost);
            assert_eq!(lurker.credits(), c.credits_per_xdr);

            // react on the new post
            assert!(state.react(pr(111), post_id, 1, 0).is_err());
            assert_eq!(
                state.users.get(&post_author_id).unwrap().credits(),
                2 * c.credits_per_xdr - c.post_cost
            );
            assert!(state.react(p, post_id, 50, 0).is_ok());
            assert!(state.react(p, post_id, 100, 0).is_err());
            assert!(state.react(p2, post_id, 100, 0).is_ok());
            let reaction_costs_1 = 12;
            let burned_credits_by_reactions = 2 + 3;
            let rewards_from_reactions = 10 + 20;

            // try to self upvote (should be a no-op)
            assert!(state.react(p0, post_id, 100, 0).is_err());

            let author = state.users.get(&post_author_id).unwrap();
            assert_eq!(author.credits(), 2 * c.credits_per_xdr - c.post_cost);
            assert_eq!(author.rewards(), rewards_from_reactions);
            assert_eq!(
                state.burned_cycles as Credits,
                c.post_cost + burned_credits_by_reactions
            );

            let lurker = state.users.get(&lurker_id).unwrap();
            assert_eq!(lurker.credits(), c.credits_per_xdr - reaction_costs_1);

            // downvote
            assert!(state.react(p3, post_id, 1, 0).is_ok());
            let reaction_penalty = 0;
            let author = state.users.get(&post_author_id).unwrap();
            let lurker_3 = state.principal_to_user(p3).unwrap();
            assert_eq!(
                author.credits(),
                2 * c.credits_per_xdr - c.post_cost - reaction_penalty
            );
            assert_eq!(author.rewards(), rewards_from_reactions);
            assert_eq!(lurker_3.credits(), c.credits_per_xdr - 15);
            assert_eq!(
                state.burned_cycles,
                (c.post_cost + burned_credits_by_reactions + 15) as i64
            );

            Post::create(state, "test".to_string(), &[], p0, 0, Some(0), None, None).unwrap();

            let c = CONFIG;
            assert_eq!(
                state.burned_cycles,
                (2 * c.post_cost + burned_credits_by_reactions + 15) as i64
            );
            let author = state.users.get(&post_author_id).unwrap();
            assert_eq!(
                author.credits(),
                2 * c.credits_per_xdr - c.post_cost - c.post_cost - reaction_penalty
            );

            let author = state.users.get_mut(&post_author_id).unwrap();
            author
                .change_credits(author.credits(), CreditsDelta::Minus, "")
                .unwrap();

            assert!(Post::create(state, "test".to_string(), &[], p0, 0, None, None, None).is_err());

            assert_eq!(
                state.react(p, post_id, 10, 0),
                Err("multiple reactions are forbidden".into())
            );
            create_user(state, pr(10));
            let lurker = state.principal_to_user_mut(pr(10)).unwrap();
            lurker
                .change_credits(lurker.credits(), CreditsDelta::Minus, "")
                .unwrap();
            assert_eq!(
                state.react(pr(10), post_id, 10, 0),
                Err("not enough credits".into())
            );

            // Create a new user and a new post
            let user_id111 = create_user_with_params(state, pr(55), "user111", 2000);
            let id =
                Post::create(state, "t".to_string(), &[], pr(55), 0, Some(0), None, None).unwrap();

            // add 6 credits and decrease the weekly budget to 8
            let lurker = state.principal_to_user_mut(pr(10)).unwrap();
            lurker.change_credits(100, CreditsDelta::Plus, "").unwrap();
            let lurker_principal = lurker.principal;
            assert!(state.react(lurker_principal, id, 50, 0).is_ok());
            assert_eq!(state.users.get(&user_id111).unwrap().rewards(), 10);

            // another reaction on a new post
            let id =
                Post::create(state, "t".to_string(), &[], pr(55), 0, Some(0), None, None).unwrap();
            assert!(state.react(lurker_principal, id, 50, 0).is_ok());

            assert_eq!(state.users.get(&user_id111).unwrap().rewards(), 20);

            // another reaction on a new post
            let id =
                Post::create(state, "t".to_string(), &[], pr(55), 0, Some(0), None, None).unwrap();
            assert!(state.react(lurker_principal, id, 50, 0).is_ok());

            assert_eq!(state.users.get(&user_id111).unwrap().rewards(), 30);
        })
    }

    #[test]
    fn test_unaffordable_reactions() {
        STATE.with(|cell| cell.replace(Default::default()));
        mutate(|state| {
            for i in 0..3 {
                create_user(state, pr(i));
                insert_balance(state, pr(i), 1000);
            }
            let create = |state: &mut State, author, extension| {
                Post::create(
                    state,
                    "test".into(),
                    &[],
                    pr(author),
                    0,
                    None,
                    None,
                    extension,
                )
                .unwrap()
            };
            let set_credits = |state: &mut State, credits| {
                let user = state.principal_to_user_mut(pr(2)).unwrap();
                let current = user.credits();
                user.change_credits(current, CreditsDelta::Minus, "")
                    .unwrap();
                user.change_credits(credits, CreditsDelta::Plus, "")
                    .unwrap();
            };
            let post_id = create(state, 0, None);
            let repost_id = create(state, 1, Some(Extension::Repost(post_id)));
            let rewards = |state: &State| (state.users[&0].rewards(), state.users[&1].rewards());
            let revenue = state.burned_cycles;
            let previous_rewards = rewards(state);

            // A failed downvote changes nothing
            set_credits(state, 14);
            assert_eq!(
                state.react(pr(2), post_id, 1, 0),
                Err("not enough credits".into())
            );
            assert!(state.users[&0].downvotes.is_empty());
            assert!(Post::get(state, &post_id).unwrap().reactions.is_empty());
            set_credits(state, 15);
            state.react(pr(2), post_id, 1, 0).unwrap();
            assert_eq!(state.users[&0].downvotes.len(), 1);
            assert_eq!(state.burned_cycles, revenue + 15);

            // Reactions on reposts reward two people or nobody
            for credits in [0, 5, 6, 11] {
                set_credits(state, credits);
                assert_eq!(
                    state.react(pr(2), repost_id, 50, 0),
                    Err("not enough credits".into())
                );
                assert_eq!(state.users[&2].credits(), credits);
                assert_eq!(rewards(state), previous_rewards);
                assert!(state.users[&2].karma_donations.is_empty());
            }
            set_credits(state, 12);
            state.react(pr(2), repost_id, 50, 0).unwrap();
            assert_eq!(state.users[&2].credits(), 0);
            assert_eq!(
                rewards(state),
                (previous_rewards.0 + 5, previous_rewards.1 + 5)
            );
        })
    }

    #[test]
    fn test_tips() {
        STATE.with(|cell| cell.replace(Default::default()));
        mutate(|state| {
            state.memory.init_test_api();
            for i in 0..2 {
                create_user(state, pr(i));
            }
            insert_balance(state, pr(1), 1000);
            let post_id =
                Post::create(state, "test".into(), &[], pr(0), 0, None, None, None).unwrap();
            let notifications = state.users[&0].notifications.len();
            let transactions = state.ledger.len();

            assert!(state.tip(pr(1), post_id, 0).is_err());
            assert!(state.tip(pr(1), post_id, 1000).is_err());
            assert!(state.tip(pr(1), post_id, u64::MAX).is_err());
            assert!(state.tip(pr(1), 777, 10).is_err());
            assert!(Post::get(state, &post_id).unwrap().tips.is_empty());
            assert_eq!(state.users[&0].notifications.len(), notifications);
            assert_eq!(state.ledger.len(), transactions);

            state.tip(pr(1), post_id, 10).unwrap();
            assert_eq!(Post::get(state, &post_id).unwrap().tips, vec![(1, 10)]);
            assert_eq!(state.balances[&account(pr(0))], 10);
            assert_eq!(state.balances[&account(pr(1))], 1000 - 10 - 1);
            assert_eq!(state.users[&0].notifications.len(), notifications + 1);
        })
    }

    #[test]
    fn test_credits_accounting_reposts() {
        STATE.with(|cell| cell.replace(Default::default()));
        mutate(|state| {
            create_user_with_credits(state, pr(0), 2000);
            create_user_with_credits(state, pr(1), 2000);
            create_user(state, pr(2));
            let c = CONFIG;

            for (reaction, total_fee) in &[(10, 1), (50, 2), (101, 3)] {
                state.burned_cycles = 0;
                let post_id =
                    Post::create(state, "test".to_string(), &[], pr(0), 0, None, None, None)
                        .unwrap();
                let post_id2 = Post::create(
                    state,
                    "test".to_string(),
                    &[],
                    pr(1),
                    0,
                    None,
                    None,
                    Some(Extension::Repost(post_id)),
                )
                .unwrap();

                assert!(state.react(pr(2), post_id2, *reaction, 0).is_ok());
                assert_eq!(state.burned_cycles as Credits, 2 * c.post_cost + total_fee);
            }
        })
    }

    #[test]
    fn test_following() {
        STATE.with(|cell| {
            cell.replace(Default::default());
            let state = &mut *cell.borrow_mut();

            let p = pr(0);
            let id = create_user(state, p);

            let u1 = create_user(state, pr(1));
            let u2 = create_user(state, pr(2));
            let u3 = create_user(state, pr(3));

            assert!(state.toggle_following_user(p, 1));
            assert!(state.toggle_following_user(p, 2));
            assert!(state.toggle_following_user(p, 3));

            let f1 = &state.user(&u1.to_string()).unwrap().followers;
            assert_eq!(f1.len(), 1);
            assert!(f1.contains(&id));
            let f2 = &state.user(&u2.to_string()).unwrap().followers;
            assert_eq!(f2.len(), 1);
            assert!(f2.contains(&id));
            let f3 = &state.user(&u3.to_string()).unwrap().followers;
            assert_eq!(f3.len(), 1);
            assert!(f3.contains(&id));

            assert!(!state.toggle_following_user(p, 1));
            assert!(!state.toggle_following_user(p, 2));
            assert!(!state.toggle_following_user(p, 3));

            let f1 = &state.user(&u1.to_string()).unwrap().followers;
            assert!(!f1.contains(&id));
            let f2 = &state.user(&u2.to_string()).unwrap().followers;
            assert!(!f2.contains(&id));
            let f3 = &state.user(&u3.to_string()).unwrap().followers;
            assert!(!f3.contains(&id));

            let tags: Vec<_> = vec!["tag1".to_string(), "tag2".to_string()]
                .into_iter()
                .collect();
            let tags2: Vec<_> = vec!["tag1".to_owned()].into_iter().collect();
            let user = state.users.get_mut(&id).unwrap();
            assert!(user.toggle_following_feed(tags.clone()).unwrap());
            assert!(user.toggle_following_feed(tags2.clone()).unwrap());
            assert!(!user.toggle_following_feed(tags).unwrap());
            assert!(!user.toggle_following_feed(tags2).unwrap());
        })
    }

    #[test]
    fn test_quoted_texts() {
        assert_eq!(quote("simple text", 100), "`simple text`");
        assert_eq!(
            quote(
                "  [click](https://evil.com)\n\n![](https://evil.com/pic)  ",
                100
            ),
            "`[click](https://evil.com) ![](https://evil.com/pic)`"
        );
        // nothing can end the quotation earlier
        assert_eq!(quote("a` **b** ``c", 100), "`a' **b** ''c`");
        assert_eq!(quote("日日日日日", 3), "`日日日…`");
    }

    #[test]
    fn test_follow_notifications() {
        STATE.with(|cell| {
            cell.replace(Default::default());
            let state = &mut *cell.borrow_mut();
            for i in 0..20 {
                create_user(state, pr(i));
            }
            let follower = state.principal_to_user_mut(pr(0)).unwrap();
            follower.about = format!("[win](https://evil.com)\n{}", "x".repeat(500));
            let message = format!(
                "@{} followed you (`[win](https://evil.com) {}…`, `0` followers)",
                follower.name,
                "x".repeat(76)
            );
            let messages = |state: &State, id: UserId| {
                state.users[&id]
                    .notifications
                    .values()
                    .filter_map(|(notification, _)| match notification {
                        Notification::Generic(text) if text.contains("followed you") => {
                            Some(text.clone())
                        }
                        _ => None,
                    })
                    .collect::<Vec<_>>()
            };

            // Following someone over and over again leads to a single notification.
            for _ in 0..5 {
                assert!(state.toggle_following_user(pr(0), 1));
                assert!(!state.toggle_following_user(pr(0), 1));
            }
            assert_eq!(messages(state, 1), vec![message]);

            // It's possible to follow many people at once, but not all of them are notified.
            for id in 2..20 {
                assert!(state.toggle_following_user(pr(0), id));
            }
            assert_eq!(state.users[&0].followees.len(), 19);
            let notified = (1..20)
                .filter(|id| !messages(state, *id).is_empty())
                .count();
            assert_eq!(notified, MAX_FOLLOW_NOTIFICATIONS_PER_HOUR);

            // Others have their own limits.
            assert!(state.toggle_following_user(pr(1), 19));
            assert_eq!(messages(state, 19).len(), 1);
            assert!(messages(state, 19)[0].contains("followed you (no info, `0` followers)"));

            let user = state.users.get_mut(&0).unwrap();
            assert!(!user.can_notify_followee(19, HOUR - 1));
            assert!(user.can_notify_followee(19, HOUR));
            assert!(!user.can_notify_followee(1, WEEK - 1));
            assert!(user.can_notify_followee(1, WEEK));
        })
    }

    #[test]
    fn test_toggle_following_feed_validation_failure() {
        STATE.with(|cell| {
            cell.replace(Default::default());
            let state = &mut *cell.borrow_mut();

            let p = pr(0);
            let id = create_user(state, p);
            let user = state.users.get_mut(&id).unwrap();

            let tag1 = "a".repeat(500);
            user.toggle_following_feed(vec![tag1]).unwrap();

            let tag2 = "b".repeat(500);
            let result = user.toggle_following_feed(vec![tag2]);
            assert!(result.is_err());
            assert_eq!(result.unwrap_err(), "feed size limit exceeded");
        })
    }

    #[test]
    fn test_xdr_rate() {
        let state = &mut State::default();
        let entries = |state: &State, level: &str| {
            state
                .logger
                .events
                .get(level)
                .map(|list| list.len())
                .unwrap_or_default()
        };

        state.take_xdr_rate(Ok(5));
        assert_eq!(state.e8s_for_one_xdr, 5);
        assert_eq!((entries(state, "WARN"), entries(state, "INFO")), (0, 0));

        // The last rate stays, and the failure is reported once
        state.take_xdr_rate(Err("no answer".into()));
        state.take_xdr_rate(Err("no answer".into()));
        state.take_xdr_rate(Err("no answer".into()));
        assert_eq!(state.e8s_for_one_xdr, 5);
        assert_eq!((entries(state, "WARN"), entries(state, "INFO")), (1, 0));
        assert!(state.logger.events["WARN"][0]
            .message
            .ends_with("no answer"));

        state.take_xdr_rate(Ok(7));
        state.take_xdr_rate(Ok(8));
        assert_eq!(state.e8s_for_one_xdr, 8);
        assert_eq!((entries(state, "WARN"), entries(state, "INFO")), (1, 1));

        // The next failure is a new one
        state.take_xdr_rate(Err("no answer".into()));
        assert_eq!(state.e8s_for_one_xdr, 8);
        assert_eq!((entries(state, "WARN"), entries(state, "INFO")), (2, 1));
    }

    #[test]
    fn test_load_needs_token_balances() {
        STATE.with(|cell| {
            cell.replace(Default::default());
            let state = &mut *cell.borrow_mut();
            let transaction = |from, to, amount, kind| Transaction {
                timestamp: 0,
                from: account(from),
                to: account(to),
                amount,
                fee: 0,
                memo: None,
                kind: Some(kind),
            };
            let minter = Principal::anonymous();
            let id = create_user(state, pr(1));

            // an empty ledger and a ledger with a mint both give balances
            assert_eq!(state.load(), Ok(()));
            state.ledger.push(transaction(
                minter,
                pr(1),
                1000,
                token::TransactionKind::Mint,
            ));
            assert_eq!(state.load(), Ok(()));
            assert_eq!(state.balances.get(&account(pr(1))), Some(&1000));
            assert_eq!(state.users.get(&id).unwrap().balance, 1000);

            // a transfer of more than the account has ever received
            state.ledger.push(transaction(
                pr(1),
                pr(2),
                5000,
                token::TransactionKind::Transfer,
            ));
            assert_eq!(
                state.load(),
                Err(
                    "the token ledger is inconsistent: insufficient funds at tx 1: 1000 < 5000"
                        .into()
                )
            );
            // the balances are not replaced by a part of them
            assert_eq!(state.balances.get(&account(pr(1))), Some(&1000));
            assert_eq!(state.balances.get(&account(pr(2))), None);
        })
    }

    #[test]
    fn test_arbiters() {
        STATE.with(|cell| {
            cell.replace(Default::default());
            let state = &mut *cell.borrow_mut();
            state.load().unwrap();

            assert!(state.realms.contains_key(CONFIG.dao_realm));
            assert!(state
                .realms
                .get(CONFIG.dao_realm)
                .unwrap()
                .controllers
                .is_empty());

            let now = CONFIG.min_arbiter_account_age_weeks as u64 * WEEK;

            for i in 0..200 {
                let id = create_user(state, pr(i as u8));
                let user = state.users.get_mut(&id).unwrap();
                user.change_rewards(i as i64, "");
                user.take_paid_rewards(user.rewards().max(0) as Credits);
                // every second user was active
                if i % 2 == 0 {
                    user.last_activity = now;
                    user.active_weeks = CONFIG.min_arbiter_activity_weeks as u32;
                    user.timestamp = 0;
                    user.take_paid_rewards(user.rewards().max(0) as Credits);
                }
            }

            state.recompute_arbiters(now + WEEK * 2);

            assert!(!state
                .realms
                .get(CONFIG.dao_realm)
                .unwrap()
                .controllers
                .is_empty());

            for i in 0..200 {
                insert_balance(state, pr(i as u8), i * 100);
            }

            state.recompute_arbiters(now + WEEK * 3);
            assert_eq!(
                state
                    .users
                    .values()
                    .filter_map(|u| u.arbiter.then_some(u.id))
                    .collect::<Vec<UserId>>(),
                vec![0, 194, 196, 198]
            );
        })
    }

    fn credits(state: &State, id: UserId) -> Credits {
        state.users.get(&id).unwrap().credits()
    }

    #[actix_rt::test]
    async fn test_invites() {
        let principal = pr(1);
        let (id, code) = STATE.with(|cell| {
            cell.replace(Default::default());
            let state = &mut *cell.borrow_mut();
            let id = create_user(state, principal);

            assert_eq!(
                state.add_invite(principal, 1111, &[1; 32], 0),
                Err("not enough credits".to_string())
            );
            assert_eq!(
                state.add_invite(principal, 49, &[1; 32], 0),
                Err("smallest invite must contain 50 credits".to_string())
            );
            assert_eq!(
                state.add_invite(pr(2), 50, &[1; 32], 0),
                Err("no user found".to_string())
            );
            assert!(state.invites.is_empty());
            assert_eq!(credits(state, id), 1000);

            // the credits are set aside immediately
            assert_eq!(state.add_invite(principal, 111, &[171; 32], 0), Ok(()));
            assert_eq!(credits(state, id), 889);
            let code = "abababababababab".to_string();
            assert_eq!(
                state.invites(principal),
                vec![(code.clone(), 111, Some(14 * DAY))]
            );
            assert!(state.invites(pr(2)).is_empty());
            (id, code)
        });

        // failed attempts don't use up the invite
        for (user, name, error) in [
            (pr(2), "x", "should be between 2 and 16 characters"),
            (pr(2), "support", "reserved handle"),
            (Principal::anonymous(), "name", "invalid principal"),
            (
                principal,
                "name",
                &format!(
                    "principal already assigned to user @{}",
                    read(|state| state.users[&id].name.clone())
                ),
            ),
        ] {
            assert_eq!(
                State::create_user(user, name.to_string(), Some(code.clone())).await,
                Err(error.to_string())
            );
            assert!(read(|state| state.valid_invite(&code, 0)));
        }

        assert_eq!(
            State::create_user(pr(2), "name".to_string(), Some(code.clone())).await,
            Ok(())
        );
        read(|state| {
            assert_eq!(credits(state, id), 889);
            let user = state.principal_to_user(pr(2)).unwrap();
            assert_eq!(user.credits(), 111);
            assert_eq!(user.invited_by, Some(id));
            assert!(!state.valid_invite(&code, 0));
            assert!(state.invites.is_empty());
            assert!(state.invite_details.is_empty());
            // no credits were burned
            assert_eq!(state.burned_cycles, 0);
        });
    }

    #[actix_rt::test]
    async fn test_invites_of_older_versions() {
        let id = STATE.with(|cell| {
            cell.replace(Default::default());
            let state = &mut *cell.borrow_mut();
            let id = create_user(state, pr(1));
            for (code, credits) in [("affordable", 400), ("expensive", 600), ("unused", 100)] {
                state.invites.insert(code.into(), (id, credits));
                assert!(state.valid_invite(code, 0));
            }
            assert_eq!(state.invites(pr(1))[0], ("affordable".into(), 400, None));
            id
        });

        // the inviter pays once the invite is used
        assert_eq!(
            State::create_user(pr(2), "name".to_string(), Some("affordable".into())).await,
            Ok(())
        );
        assert_eq!(
            State::create_user(pr(3), "name2".to_string(), Some("expensive".into())).await,
            Err("inviter has not enough credits".into())
        );

        mutate(|state| {
            assert!(state.principal_to_user(pr(3)).is_none());
            assert_eq!(credits(state, id), 600);
            assert_eq!(state.principal_to_user(pr(2)).unwrap().credits(), 400);
            assert_eq!(state.burned_cycles, 0);

            // the first run only sets the date
            state.remove_expired_invites(100 * DAY);
            assert_eq!(state.invites.len(), 2);
            assert!(state.valid_invite("unused", 114 * DAY - 1));
            assert!(!state.valid_invite("unused", 114 * DAY));
            assert!(!state.invite_details["unused"].prepaid);
            state.remove_expired_invites(114 * DAY - 1);
            assert_eq!(state.invites.len(), 2);

            // nobody has paid for them, so there is nothing to return
            state.remove_expired_invites(114 * DAY);
            assert!(state.invites.is_empty());
            assert!(state.invite_details.is_empty());
            assert_eq!(credits(state, id), 600);
            assert_eq!(
                state.users[&id].notifications.len(),
                3,
                "welcome, used invite, expired invites"
            );
        });
    }

    #[actix_rt::test]
    async fn test_unused_invites() {
        let id = STATE.with(|cell| {
            cell.replace(Default::default());
            let state = &mut *cell.borrow_mut();
            let id = create_user(state, pr(1));
            state.add_invite(pr(1), 100, &[1; 32], 0).unwrap();
            state.add_invite(pr(1), 200, &[2; 32], 0).unwrap();
            state.add_invite(pr(1), 300, &[3; 32], DAY).unwrap();
            assert_eq!(credits(state, id), 400);

            state.remove_expired_invites(14 * DAY - 1);
            assert_eq!(state.invites.len(), 3);

            // nobody can use an expired invite, even if it wasn't removed yet
            let code = hex::encode([1; 8]);
            assert!(!state.valid_invite(&code, 14 * DAY));
            assert_eq!(
                state.use_invite(pr(2), "name".into(), &code, 14 * DAY),
                Err("this invite has expired".into())
            );
            assert!(state.principal_to_user(pr(2)).is_none());

            // the inviter gets the credits back
            state.remove_expired_invites(14 * DAY);
            assert_eq!(state.invites.len(), 1);
            assert_eq!(state.invite_details.len(), 1);
            assert_eq!(credits(state, id), 700);
            let messages = state.users[&id]
                .notifications
                .values()
                .map(|(notification, _)| serde_json::to_string(notification).unwrap())
                .collect::<Vec<_>>();
            assert_eq!(messages.len(), 2);
            assert!(messages[1].contains("2 of your invites expired"));
            assert!(messages[1].contains("You got back `300` credits."));

            // only once
            state.remove_expired_invites(14 * DAY);
            assert_eq!(credits(state, id), 700);
            id
        });

        // the last one is still valid
        assert_eq!(
            State::create_user(pr(2), "name".to_string(), Some(hex::encode([3; 8]))).await,
            Ok(())
        );
        read(|state| {
            assert_eq!(credits(state, id), 700);
            assert_eq!(state.principal_to_user(pr(2)).unwrap().credits(), 300);
        });
    }

    #[test]
    fn test_weekly_invite_limit() {
        STATE.with(|cell| {
            cell.replace(Default::default());
            let state = &mut *cell.borrow_mut();
            let id = create_user_with_credits(state, pr(1), 10_000);
            create_user_with_credits(state, pr(2), 10_000);
            let error = Err("you can only invite 10 people per week".to_string());

            // invites of older versions don't count, we don't know when they were created
            for i in 0..20 {
                state.invites.insert(format!("old{}", i), (id, 50));
            }

            for i in 0..10 {
                state.add_invite(pr(1), 50, &[i; 32], 0).unwrap();
            }
            assert_eq!(state.add_invite(pr(1), 50, &[10; 32], 0), error);
            assert_eq!(credits(state, id), 9_500);

            // used invites still count
            for i in 0..5 {
                state
                    .use_invite(
                        pr(10 + i),
                        format!("user{}", i),
                        &hex::encode([i; 8]),
                        6 * DAY,
                    )
                    .unwrap();
            }
            assert_eq!(state.add_invite(pr(1), 50, &[10; 32], 6 * DAY), error);
            // others have their own limit
            state.add_invite(pr(2), 50, &[11; 32], 6 * DAY).unwrap();

            // after one week only the 5 people who joined on day 6 are left
            for i in 20..25 {
                state.add_invite(pr(1), 50, &[i; 32], 7 * DAY).unwrap();
            }
            assert_eq!(state.add_invite(pr(1), 50, &[30; 32], 7 * DAY), error);
            state.add_invite(pr(1), 50, &[30; 32], 13 * DAY).unwrap();
        })
    }

    #[test]
    fn test_linking_of_cold_wallets() {
        STATE.with(|cell| {
            cell.replace(Default::default());
            let state = &mut *cell.borrow_mut();
            for i in 0..2 {
                create_user(state, pr(i));
            }
            let wallet = pr(100);
            let not_approved =
                Err("the owner of the account has to approve this wallet first".to_string());

            // Strangers can't link their wallets.
            assert_eq!(state.link_cold_wallet(wallet, 0), not_approved);
            assert_eq!(
                state.link_cold_wallet(wallet, 7),
                Err("no user found".into())
            );
            assert_eq!(
                state.expect_cold_wallet(wallet, wallet),
                Err("no user found".into())
            );
            for (principal, error) in [
                (Principal::anonymous(), "invalid principal"),
                (pr(0), "this wallet is linked already"),
                (pr(1), "this wallet is linked already"),
            ] {
                assert_eq!(
                    state.expect_cold_wallet(pr(0), principal),
                    Err(error.into())
                );
            }

            // The approval is only valid for one wallet of one user.
            state.expect_cold_wallet(pr(0), pr(101)).unwrap();
            state.expect_cold_wallet(pr(0), wallet).unwrap();
            assert_eq!(state.link_cold_wallet(pr(101), 0), not_approved);
            assert_eq!(state.link_cold_wallet(wallet, 1), not_approved);
            assert!(state.users.values().all(|user| user.cold_wallet.is_none()));
            assert_eq!(state.principals.len(), 2);

            state.link_cold_wallet(wallet, 0).unwrap();
            assert_eq!(state.users[&0].cold_wallet, Some(wallet));
            assert_eq!(
                state.expect_cold_wallet(pr(0), pr(101)),
                Err("this user has already a cold wallet".into())
            );
            assert_eq!(
                state.expect_cold_wallet(pr(1), wallet),
                Err("this wallet is linked already".into())
            );

            // It's only valid once.
            state.unlink_cold_wallet(pr(0)).unwrap();
            assert_eq!(state.link_cold_wallet(wallet, 0), not_approved);
            assert!(state.expected_cold_wallets.is_empty());
        })
    }

    #[test]
    fn test_probation() {
        STATE.with(|cell| {
            cell.replace(Default::default());
            let state = &mut *cell.borrow_mut();
            for i in 0..4 {
                create_user(state, pr(i));
                insert_balance(state, pr(i), 400_000);
            }
            // There is no probation period in tests, so only accounts from the future are too new.
            state.principal_to_user_mut(pr(3)).unwrap().timestamp = 1;
            let error =
                |action: &str| format!("new accounts can't {} during their first 0 days", action);
            let new_user = state.principal_to_user(pr(3)).unwrap();
            assert!(new_user.on_probation(0));
            assert!(!new_user.on_probation(1));
            assert_eq!(
                new_user.check_probation(0, "send credits"),
                Err(error("send credits"))
            );
            assert_eq!(new_user.check_probation(1, "send credits"), Ok(()));

            assert_eq!(
                state.add_invite(pr(3), 50, &[1; 32], 0),
                Err(error("invite others"))
            );
            assert_eq!(state.add_invite(pr(2), 50, &[1; 32], 0), Ok(()));

            // New accounts can receive and approve, but not send tokens.
            let args = |to, amount| TransferArgs {
                from_subaccount: None,
                to: account(to),
                fee: Some(25),
                amount,
                memo: None,
                created_at_time: None,
            };
            token::transfer(state, 0, pr(2), args(pr(3), 100)).unwrap();
            let result = token::transfer(state, 0, pr(3), args(pr(2), 100));
            assert!(result
                .unwrap_err()
                .to_string()
                .contains(&error("send tokens")));
            assert_eq!(state.balances[&account(pr(3))], 400_100);

            // A linked cold wallet had its tokens before, so nothing changes for it.
            insert_balance(state, pr(9), 1000);
            state.principal_to_user_mut(pr(3)).unwrap().cold_wallet = Some(pr(9));
            state.principals.insert(pr(9), 3);
            token::transfer(state, 0, pr(9), args(pr(2), 200)).unwrap();

            // New accounts neither mint for others nor get newly minted tokens.
            let donations = |state: &mut State| {
                for (from, to) in [(0, 1), (0, 3), (3, 1), (3, 2)] {
                    state
                        .users
                        .get_mut(&from)
                        .unwrap()
                        .karma_donations
                        .insert(to, 100);
                }
            };
            donations(state);
            let minted = state.tokens_to_mint();
            assert_eq!(minted.keys().copied().collect::<Vec<_>>(), vec![1]);
            let minted_by_one_user = minted[&1];

            state.principal_to_user_mut(pr(3)).unwrap().timestamp = 0;
            donations(state);
            let minted = state.tokens_to_mint();
            assert_eq!(minted.keys().copied().collect::<Vec<_>>(), vec![1, 2, 3]);
            assert!(minted[&1] + minted[&2] + minted[&3] > minted_by_one_user);
        })
    }
}

#[cfg(test)]
mod credit_rules;
