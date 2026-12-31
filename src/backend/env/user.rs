use super::{reports::Report, *};
use ic_ledger_types::{AccountIdentifier, DEFAULT_SUBACCOUNT};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

pub type UserId = u64;

#[derive(Default, Serialize, Deserialize)]
pub struct Filters {
    pub users: BTreeSet<UserId>,
    pub tags: BTreeSet<String>,
    pub realms: BTreeSet<String>,
    pub noise: UserFilter,
}

#[derive(PartialEq)]
pub enum CreditsDelta {
    Plus,
    Minus,
}

#[derive(Clone, Serialize, Deserialize)]
pub enum Predicate {
    ReportOpen(PostId),
    UserReportOpen(UserId),
    Proposal(PostId),
}

#[derive(Clone, Serialize, Deserialize)]
pub enum Notification {
    NewPost(String, PostId),
    Generic(String),
    Conditional(String, Predicate),
    WatchedPostEntries(PostId, Vec<PostId>),
}

// This struct will hold user's new post until it's saved.
#[derive(Default)]
pub struct Draft {
    pub body: String,
    pub realm: Option<String>,
    pub extension: Option<Blob>,
    pub blobs: Vec<(String, Blob)>,
    pub timestamp: Time,
}

impl Draft {
    pub const MAX_BLOBS: usize = 30;

    /// Returns the size of all images.
    pub fn size(&self) -> usize {
        self.blobs.iter().map(|(_, blob)| blob.len()).sum()
    }
}

#[derive(Default, PartialEq, Serialize, Deserialize)]
pub struct UserFilter {
    age_days: u64,
    safe: bool,
    balance: Token,
    num_followers: usize,
    #[serde(default)]
    downvotes: usize,
}

impl UserFilter {
    pub fn passes(&self, filter: &UserFilter) -> bool {
        let UserFilter {
            age_days,
            safe,
            balance,
            num_followers,
            downvotes,
        } = filter;
        (*downvotes == 0 || self.downvotes <= *downvotes)
            && self.age_days >= *age_days
            && (self.safe || !*safe)
            && self.balance >= *balance
            && self.num_followers >= *num_followers
    }
}

/// Where an avatar is stored: the id of the bucket, the offset and the length.
pub type Avatar = (String, u64, usize);

#[derive(Serialize, Deserialize)]
pub struct User {
    pub id: UserId,
    pub name: String,
    pub num_posts: usize,
    pub bookmarks: VecDeque<PostId>,
    pub about: String,
    pub account: String,
    pub settings: BTreeMap<String, String>,
    pub cold_wallet: Option<Principal>,
    cycles: Credits,
    rewards: i64,
    pub feeds: Vec<BTreeSet<String>>,
    pub followees: BTreeSet<UserId>,
    pub followers: BTreeSet<UserId>,
    pub timestamp: u64,
    messages: u64,
    pub last_activity: u64,
    pub arbiter: bool,
    #[serde(default)]
    pub dev: bool,
    pub invited_by: Option<UserId>,
    pub accounting: VecDeque<(Time, String, i64, String)>,
    pub realms: Vec<String>,
    pub balance: Token,
    pub cold_balance: Token,
    pub active_weeks: u32,
    pub principal: Principal,
    pub report: Option<Report>,
    /// Posts with confirmed reports and the time of the decision.
    pub post_reports: BTreeMap<PostId, Time>,
    pub blacklist: BTreeSet<UserId>,
    pub treasury_e8s: u64,
    #[serde(skip)]
    pub draft: Option<Draft>,
    pub filters: Filters,
    pub karma_donations: BTreeMap<UserId, Credits>,
    pub previous_names: Vec<String>,
    pub governance: bool,
    pub notifications: BTreeMap<u64, (Notification, bool)>,
    pub downvotes: BTreeMap<UserId, Time>,
    pub show_posts_in_realms: bool,
    pub posts: Vec<PostId>,
    #[serde(default)]
    pub controlled_realms: HashSet<String>,
    #[serde(default)]
    pub mention_cost: Credits,
    /// The user's avatar JPEG in the bucket.
    /// None = no avatar. `#[serde(default)]` is mandatory: old records lack this key and
    /// would otherwise panic on post_upgrade deserialization.
    #[serde(default)]
    pub avatar: Option<Avatar>,
    /// The number of bytes that the user has sent on the given day without paying for them.
    #[serde(skip)]
    unpaid_uploads: (u64, usize),
    /// The last time when other users were notified that this user follows them.
    #[serde(skip)]
    follow_notifications: BTreeMap<UserId, Time>,
}

/// We pay cycles for every received byte, but users only pay for successful posts. This is how many
/// bytes everyone can send us for free per day.
const MAX_UNPAID_UPLOADS_PER_DAY: usize = 64 * 1024 * 1024;

impl User {
    /// Returns the number of bytes uploaded today without paying for them.
    fn unpaid_uploads(&self) -> usize {
        let (day, bytes) = self.unpaid_uploads;
        if day == time() / DAY {
            bytes
        } else {
            0
        }
    }

    /// Everyone is notified only once per week about the same new follower.
    pub fn can_notify_followee(&mut self, followee: UserId, now: Time) -> bool {
        self.follow_notifications
            .retain(|_, timestamp| *timestamp + WEEK > now);
        let sent_within_last_hour = self
            .follow_notifications
            .values()
            .filter(|timestamp| **timestamp + HOUR > now)
            .count();
        if sent_within_last_hour >= MAX_FOLLOW_NOTIFICATIONS_PER_HOUR
            || self.follow_notifications.contains_key(&followee)
        {
            return false;
        }
        self.follow_notifications.insert(followee, now);
        true
    }

    pub fn can_upload(&self, bytes: usize) -> bool {
        self.unpaid_uploads().saturating_add(bytes) <= MAX_UNPAID_UPLOADS_PER_DAY
    }

    pub fn change_unpaid_uploads(&mut self, received: usize, paid: usize) {
        self.unpaid_uploads = (
            time() / DAY,
            self.unpaid_uploads()
                .saturating_add(received)
                .saturating_sub(paid),
        );
    }

    pub fn accepts(&self, user_id: UserId, filter: &UserFilter) -> bool {
        !self.blacklist.contains(&user_id)
            && !self.filters.users.contains(&user_id)
            && (self.followees.contains(&user_id) || filter.passes(&self.filters.noise))
    }

    fn controls(&self, state: &State, realm_id: &RealmId) -> bool {
        state
            .realms
            .get(realm_id)
            .is_some_and(|realm| realm.controllers.contains(&self.id))
    }

    /// Returns the test for the posts in the tabs of the home page, or of the realm that is open.
    /// Whom and what the user blocked or muted stays out. An open realm doesn't count as muted, the
    /// noise filter is for the home page only, and controllers see everything in their own realm.
    /// Make it once per request: it prepares the muted hashtags, they are compared without capitals.
    pub fn tab_filter<'a>(
        &'a self,
        state: &'a State,
        open_realm: Option<&RealmId>,
    ) -> impl Fn(&Post) -> bool + 'a {
        let open_realm = open_realm.cloned();
        let in_own_realm = open_realm
            .as_ref()
            .is_some_and(|realm_id| self.controls(state, realm_id));
        let muted_tags: BTreeSet<_> = self
            .filters
            .tags
            .iter()
            .map(|tag| tag.to_lowercase())
            .collect();
        move |post: &Post| {
            if post.user == self.id || in_own_realm {
                return true;
            }
            let muted = self.filters.users.contains(&post.user)
                || !muted_tags.is_empty()
                    && post
                        .tags
                        .iter()
                        .any(|tag| muted_tags.contains(&tag.to_lowercase()))
                || post
                    .realm
                    .as_ref()
                    .is_some_and(|id| self.filters.realms.contains(id) && post.realm != open_realm);
            !muted
                && !self.blacklist.contains(&post.user)
                && (open_realm.is_some()
                    || state
                        .users
                        .get(&post.user)
                        .is_none_or(|author| self.accepts(author.id, &author.get_filter())))
        }
    }

    /// Arbiters have to see the posts of a reported user to be able to vote, also if they blocked
    /// them.
    pub fn judges(&self, user: &User) -> bool {
        self.arbiter && user.report.as_ref().is_some_and(|report| !report.closed)
    }

    /// Whether the post is shown to the user who opens it or its discussion. Posts of blocked people
    /// aren't, unless the user has to judge them: as a controller of their realm, as a voter on a
    /// proposal, or as an arbiter if the post was reported.
    pub fn can_open(&self, state: &State, post: &Post) -> bool {
        !self.blacklist.contains(&post.user)
            || matches!(post.extension, Some(Extension::Proposal(_)))
            || post
                .realm
                .as_ref()
                .is_some_and(|realm_id| self.controls(state, realm_id))
            || self.arbiter && post.report.as_ref().is_some_and(|report| !report.closed)
    }

    pub fn get_filter(&self) -> UserFilter {
        UserFilter {
            age_days: (time() - self.timestamp) / DAY,
            safe: !self.controversial(),
            balance: self.total_balance() / token::base(),
            num_followers: self.followers.len(),
            downvotes: self.downvotes.len(),
        }
    }

    /// Controversial users don't participate in minting and revenue distributions and can't
    /// downvote.
    pub fn controversial(&self) -> bool {
        // Users 0 and 2 are immune to controversial status
        self.id != 0 && self.id != 2 && self.rewards < 0 || self.frozen()
    }

    /// Returns `true` if arbiters recently confirmed a report of the user or of one of their posts.
    ///
    /// Frozen users can't move their tokens and lose their roles, so this must never depend on
    /// anything a single user can cause. Open reports or negative rewards are not enough.
    pub fn frozen(&self) -> bool {
        // Users 0 and 2 are immune
        if self.id == 0 || self.id == 2 {
            return false;
        }
        self.post_reports
            .values()
            .any(|timestamp| timestamp + CONFIG.user_report_validity_days * DAY >= time())
            || self
                .report
                .as_ref()
                .map(|report| report.recently_confirmed())
                .unwrap_or_default()
    }

    /// Without this period, the same credits and tokens could be passed on from one new account to
    /// the next one over and over again.
    pub fn on_probation(&self, now: Time) -> bool {
        now < self.timestamp + CONFIG.probation_days * DAY
    }

    pub fn check_probation(&self, now: Time, action: &str) -> Result<(), String> {
        if self.on_probation(now) {
            return Err(format!(
                "new accounts can't {} during their first {} days",
                action, CONFIG.probation_days
            ));
        }
        Ok(())
    }

    pub fn new(principal: Principal, id: UserId, timestamp: u64, name: String) -> Self {
        Self {
            id,
            name,
            about: Default::default(),
            report: None,
            post_reports: Default::default(),
            blacklist: Default::default(),
            posts: Default::default(),
            account: AccountIdentifier::new(&principal, &DEFAULT_SUBACCOUNT).to_string(),
            settings: Default::default(),
            cycles: 0,
            timestamp,
            num_posts: 0,
            bookmarks: Default::default(),
            feeds: Default::default(),
            followees: vec![id].into_iter().collect(),
            followers: Default::default(),
            accounting: Default::default(),
            last_activity: timestamp,
            arbiter: false,
            dev: false,
            invited_by: None,
            realms: Default::default(),
            messages: 0,
            notifications: Default::default(),
            balance: 0,
            active_weeks: 0,
            principal,
            treasury_e8s: 0,
            draft: None,
            filters: Default::default(),
            karma_donations: Default::default(),
            previous_names: Default::default(),
            rewards: 0,
            cold_wallet: None,
            cold_balance: 0,
            governance: true,
            downvotes: Default::default(),
            show_posts_in_realms: true,
            controlled_realms: Default::default(),
            mention_cost: 0,
            avatar: None,
            unpaid_uploads: Default::default(),
            follow_notifications: Default::default(),
        }
    }

    pub fn total_balance(&self) -> Token {
        self.balance + self.cold_balance
    }

    /// Deactivate user by resetting activity and clearing transient data
    pub fn deactivate(&mut self) {
        self.active_weeks = 0;
        self.notifications.clear();
        self.accounting.clear();
        self.draft.take();
    }

    pub fn posts<'a>(
        &'a self,
        state: &'a State,
        offset: PostId,
        with_comments: bool,
    ) -> Box<dyn Iterator<Item = &'a Post> + 'a> {
        Box::new(
            self.posts
                .iter()
                .rev()
                .skip_while(move |post_id| offset > 0 && post_id > &&offset)
                .filter_map(move |post_id| Post::get(state, post_id))
                .filter(move |post| with_comments || post.parent.is_none()),
        )
    }

    pub fn toggle_bookmark(&mut self, post_id: PostId) -> bool {
        if self.bookmarks.contains(&post_id) {
            self.bookmarks.retain(|id| id != &post_id);
            return false;
        }
        if self.bookmarks.len() >= 10000 {
            return false;
        }
        self.bookmarks.push_front(post_id);
        self.notify_about_post("Added to your bookmarks", post_id);
        true
    }

    pub fn toggle_blacklist(&mut self, user_id: UserId) {
        if self.blacklist.contains(&user_id) {
            self.blacklist.remove(&user_id);
        } else if self.blacklist.len() < 1000 {
            self.blacklist.insert(user_id);
        }
    }

    pub fn toggle_filter(&mut self, filter: String, value: String) -> Result<(), String> {
        if value.len() > 100 {
            return Err("filter value too long".into());
        }
        match filter.as_str() {
            "user" => match value.parse() {
                Err(_) => Err("cannot parse user id".to_string()),
                Ok(id) => {
                    if self.filters.users.len() >= 1000 && !self.filters.users.contains(&id) {
                        return Err("too many filtered users".into());
                    }
                    if !self.filters.users.remove(&id) {
                        self.filters.users.insert(id);
                        self.followees.remove(&id);
                    }
                    Ok(())
                }
            },
            "tag" => {
                let tag = value.to_lowercase();
                // Mutes are stored the way they were typed. The same hashtag can be there in several
                // spellings, all of them go at once.
                let mutes = self.filters.tags.len();
                self.filters
                    .tags
                    .retain(|muted| muted.to_lowercase() != tag);
                if self.filters.tags.len() < mutes {
                    return Ok(());
                }
                // Hashtags of posts are limited in characters too.
                if value.chars().count() > CONFIG.max_tag_length {
                    return Err("tag too long".into());
                }
                if mutes >= 1000 {
                    return Err("too many filtered tags".into());
                }
                self.feeds.retain(|feed| !feed.contains(&tag));
                self.filters.tags.insert(value);
                Ok(())
            }
            "realm" => {
                if value.len() > CONFIG.max_realm_name {
                    return Err("realm name too long".into());
                }
                if self.filters.realms.len() >= 100 && !self.filters.realms.contains(&value) {
                    return Err("too many filtered realms".into());
                }
                if !self.filters.realms.remove(&value) {
                    self.filters.realms.insert(value);
                }
                Ok(())
            }
            _ => Err("filter unknown".into()),
        }
    }

    pub fn active_within_weeks(&self, now: u64, n: u64) -> bool {
        self.last_activity + n * WEEK > now
    }

    pub fn valid_info(about: &str, settings: &BTreeMap<String, String>) -> bool {
        about.len()
            + settings
                .keys()
                .chain(settings.values())
                .map(|v| v.len())
                .sum::<usize>()
            < CONFIG.max_user_info_length
    }

    fn insert_notifications(&mut self, notification: Notification) {
        self.messages += 1;
        self.notifications
            .insert(self.messages, (notification, false));
        while self.notifications.len() > 200 {
            self.notifications.pop_first();
        }
    }

    pub fn clear_notifications(&mut self, mut ids: Vec<u64>) {
        if ids.is_empty() {
            ids = self.notifications.keys().cloned().collect();
        }
        ids.into_iter().for_each(|id| {
            if let Some((_, read)) = self.notifications.get_mut(&id) {
                *read = true
            };
        });
    }

    pub fn toggle_following_feed(&mut self, tags: Vec<String>) -> Result<bool, String> {
        const MAX_QUERY_SIZE: usize = 1000;

        let tags_size = tags.iter().map(|tag| tag.len()).sum::<usize>();
        if tags_size > MAX_QUERY_SIZE {
            return Err("feed size limit exceeded".to_string());
        }

        let tags: std::collections::BTreeSet<String> =
            tags.into_iter().map(|tag| tag.to_lowercase()).collect();
        if let Some(i) = covered_by_feeds(&self.feeds, &tags, true) {
            self.feeds.remove(i);
            return Ok(false);
        }

        if self
            .feeds
            .iter()
            .flat_map(|feed| feed.iter().map(|tag| tag.len()))
            .sum::<usize>()
            + tags_size
            >= MAX_QUERY_SIZE
        {
            return Err("feed size limit exceeded".to_string());
        }

        // A muted hashtag would keep hiding what the user wants to follow now.
        self.filters
            .tags
            .retain(|muted| !tags.contains(&muted.to_lowercase()));

        self.feeds.push(tags);
        Ok(true)
    }

    pub fn personal_feed<'a>(
        &'a self,
        state: &'a State,
        page: usize,
        offset: PostId,
    ) -> Box<dyn Iterator<Item = &'a Post> + 'a> {
        let wanted = self.tab_filter(state, None);
        Box::new(
            state
                .last_posts(None, offset, self.timestamp, false)
                .filter(move |post| {
                    post.realm
                        .as_ref()
                        .map(|realm_id| self.show_posts_in_realms || self.realms.contains(realm_id))
                        .unwrap_or(true)
                })
                .filter(move |post| {
                    if self.followees.contains(&post.user) {
                        return true;
                    }
                    if self.feeds.is_empty() {
                        return false;
                    }
                    let lc_tags: BTreeSet<_> = post.tags.iter().map(|t| t.to_lowercase()).collect();
                    covered_by_feeds(&self.feeds, &lc_tags, false).is_some()
                })
                // Following somebody or a hashtag doesn't outweigh a block or a mute.
                .filter(move |post| wanted(post))
                .skip(page * CONFIG.feed_page_size)
                .take(CONFIG.feed_page_size),
        )
    }

    pub fn notify_with_params<T: AsRef<str>>(&mut self, message: T, predicate: Option<Predicate>) {
        let message = shorten(message.as_ref(), MAX_LOG_LENGTH);
        self.insert_notifications(match predicate {
            None => Notification::Generic(message),
            Some(predicate) => Notification::Conditional(message, predicate),
        });
    }

    pub fn notify<T: AsRef<str>>(&mut self, message: T) {
        self.notify_with_params(message, None)
    }

    pub fn notify_about_post<T: AsRef<str>>(&mut self, message: T, post_id: PostId) {
        let message = shorten(message.as_ref(), MAX_LOG_LENGTH);
        self.insert_notifications(Notification::NewPost(message, post_id));
    }

    pub fn notify_about_watched_post(&mut self, post_id: PostId, comment: PostId, parent: PostId) {
        let entry = self
            .notifications
            .iter()
            .find(|(_, notification)| {
                matches!(notification, (Notification::WatchedPostEntries(id, _), false)
                        if id == &post_id)
            })
            .map(|(a, b)| (*a, b.clone()));
        let notification = entry
            .map(|(existing_id, mut notification)| {
                self.notifications.remove(&existing_id);
                if let Notification::WatchedPostEntries(_, entries) = &mut notification.0 {
                    entries.retain(|id| *id != parent);
                    entries.push(comment);
                }
                notification.0
            })
            .unwrap_or_else(|| Notification::WatchedPostEntries(post_id, vec![comment]));
        self.insert_notifications(notification);
    }

    pub fn change_credits<T: ToString>(
        &mut self,
        amount: Credits,
        delta: CreditsDelta,
        log: T,
    ) -> Result<(), String> {
        if delta == CreditsDelta::Minus && amount <= self.cycles || delta == CreditsDelta::Plus {
            if delta == CreditsDelta::Plus {
                self.cycles = self
                    .cycles
                    .checked_add(amount)
                    .ok_or("wrong positive delta amount")?;
            } else {
                self.cycles = self
                    .cycles
                    .checked_sub(amount)
                    .ok_or("wrong negative delta amount")?;
            }
            self.add_accounting_log(
                time(),
                "CRE".to_string(),
                if delta == CreditsDelta::Plus {
                    amount as i64
                } else {
                    -(amount as i64)
                },
                log.to_string(),
            );
            return Ok(());
        }
        Err("not enough credits".into())
    }

    pub fn change_rewards<T: ToString>(&mut self, amount: i64, log: T) {
        // Auto-topup disabled - users must wait for weekly distribution or buy credits with ICP
        // let credits_needed = CONFIG.credits_per_xdr.saturating_sub(self.credits());
        // if credits_needed > 0 && amount > 0 && self.rewards() > 0 {
        //     self.change_credits(
        //         amount as Credits,
        //         CreditsDelta::Plus,
        //         "credits top-up from rewards",
        //     )
        //     .expect("couldn't top up credits");
        //     return;
        // }
        self.rewards = self.rewards.saturating_add(amount);
        self.add_accounting_log(time(), "RWD".to_string(), amount, log.to_string());
    }

    fn add_accounting_log(&mut self, time: Time, level: String, amount: i64, log: String) {
        self.accounting
            .push_front((time, level, amount, shorten(&log, MAX_LOG_LENGTH)));
        while self.accounting.len() > 300 {
            self.accounting.pop_back();
        }
    }

    pub fn rewards(&self) -> i64 {
        self.rewards
    }

    /// Removes rewards that were paid out. The balance could have changed since the payout started.
    pub fn take_paid_rewards(&mut self, amount: Credits) {
        self.rewards = self.rewards.saturating_sub(amount as i64);
    }

    pub fn credits(&self) -> Credits {
        self.cycles
    }

    pub fn update_settings(
        caller: Principal,
        settings: BTreeMap<String, String>,
    ) -> Result<(), String> {
        mutate(|state| {
            if let Some(user) = state.principal_to_user_mut(caller) {
                if !User::valid_info(&user.about, &settings) {
                    return Err("inputs too long".to_string());
                }

                if settings.get("theme") == Some(&"custom".to_string()) {
                    let required = 1200 * token::base();
                    if user.total_balance() < required {
                        return Err(format!(
                            "Custom theme requires at least 1200 {} tokens",
                            CONFIG.token_symbol
                        ));
                    }
                }

                user.settings = settings;
            }
            Ok(())
        })
    }

    pub fn update(
        caller: Principal,
        new_name: Option<String>,
        about: String,
        filter: UserFilter,
        governance: bool,
        show_posts_in_realms: bool,
    ) -> Result<(), String> {
        mutate(|state| {
            let user = state.principal_to_user(caller).ok_or("user not found")?;
            if !User::valid_info(&about, &user.settings) {
                return Err("inputs too long".to_string());
            }
            let user_id = user.id;
            let old_name = user.name.clone();
            if let Some(name) = &new_name {
                state.validate_username(name)?;
                state.charge(user_id, CONFIG.name_change_cost, "name change")?;
                state
                    .logger
                    .info(format!("@{} changed name to @{} 🪪", old_name, name));
            }
            if let Some(user) = state.principal_to_user_mut(caller) {
                user.about = about;
                user.governance = governance;
                user.filters.noise = filter;
                user.show_posts_in_realms = show_posts_in_realms;
                if let Some(name) = new_name {
                    user.previous_names.push(user.name.clone());
                    user.name = name;
                }
                Ok(())
            } else {
                Err("no user found".into())
            }
        })
    }

    /// Integer square root using Newton-Raphson method
    fn isqrt(n: u128) -> u128 {
        if n == 0 {
            return 0;
        }
        let mut x = n;
        let mut y = x.div_ceil(2);
        while y < x {
            x = y;
            y = (x + n / x) / 2;
        }
        x
    }

    /// Integer cube root using Newton-Raphson method
    fn icbrt(n: u128) -> u128 {
        if n == 0 {
            return 0;
        }
        let mut x = n;
        // Use n/x/x instead of n/(x*x) to avoid overflow on first iterations
        let mut y = (2 * x + n / x / x) / 3;
        while y < x {
            x = y;
            y = (2 * x + n / x / x) / 3;
        }
        x
    }

    /// Calculates effective donation cap using RBC and DMT
    /// RBC: base_cap = 1200 * sixth_root(user_balance / max_holder_balance)
    /// DMT: tier_bonus = floor((balance - 1200) / 1200) * 200
    fn calculate_effective_cap(&self, state: &State) -> Token {
        let base = token::base();
        let standard_cap = CONFIG.max_spendable_tokens;

        // Users 0 and 2 get standard cap
        if self.id == 0 || self.id == 2 {
            return standard_cap;
        }

        let max_holder = state.max_holder_tokens;
        let user_balance = self.total_balance();

        if max_holder == 0 {
            return standard_cap;
        }

        // RBC calculation with precision scaling
        // 6th root = sqrt(cbrt(x)), using 10^12 scaling
        // cbrt(10^12) = 10^4, sqrt(10^4) = 10^2 = 100
        const PRECISION_SCALE: u128 = 1_000_000;
        let scaled_numerator = (user_balance as u128)
            .saturating_mul(PRECISION_SCALE)
            .saturating_mul(PRECISION_SCALE);
        let scaled_ratio = scaled_numerator / (max_holder as u128);
        let cbrt_scaled = Self::icbrt(scaled_ratio);
        let sixth_root_scaled = Self::isqrt(cbrt_scaled);
        let base_cap_u128 = (standard_cap as u128).saturating_mul(sixth_root_scaled) / 100;
        debug_assert!(base_cap_u128 <= u64::MAX as u128, "RBC base_cap overflow");
        let base_cap = base_cap_u128 as Token;

        // DT: Tier bonus
        let balance_in_tokens = user_balance / base;
        let tier_bonus = if balance_in_tokens > 1200 {
            let tiers = (balance_in_tokens - 1200) / 1200;
            tiers.saturating_mul(200).saturating_mul(base)
        } else {
            0
        };

        base_cap.saturating_add(tier_bonus)
    }

    pub fn mintable_tokens(
        &self,
        state: &State,
        user_shares: u64,
        boostraping_mode: bool,
    ) -> Box<dyn Iterator<Item = (UserId, Token)> + '_> {
        if self.controversial() || self.on_probation(time()) {
            return Box::new(std::iter::empty());
        }
        let ratio = state.minting_ratio();
        let base = token::base();
        let karma_donated_total: Credits = self.karma_donations.values().sum();
        // we can donate only min(balance/ratio, donated_karma/ratio);
        let donated_karma = karma_donated_total * base;
        // Calculate effective cap using RBC and DT
        let effective_cap = self.calculate_effective_cap(state);
        let spendable_tokens = if boostraping_mode {
            // During the bootstrap period, use karma and not balances
            donated_karma
        } else {
            self.total_balance().min(donated_karma).min(effective_cap)
        } / ratio;
        let spendable_tokens_per_user = spendable_tokens / user_shares;

        let priority_factor = |user_id| {
            let balance = state
                .users
                .get(&user_id)
                .map(|user| user.total_balance())
                .unwrap_or_default()
                / base;
            if balance <= 100 {
                1.2
            } else if balance <= 250 {
                1.15
            } else if balance <= 500 {
                1.1
            } else {
                1.0
            }
        };

        let shares = self
            .karma_donations
            .iter()
            .filter(|(user_id, _)| {
                state
                    .users
                    .get(user_id)
                    .map(|user| !user.controversial() && !user.on_probation(time()))
                    .unwrap_or_default()
            })
            .map(|(user_id, karma_donated)| {
                (
                    *user_id,
                    (*karma_donated as f32 / karma_donated_total as f32
                        * priority_factor(*user_id)
                        * 100.0_f32) as u64,
                )
            })
            .collect::<Vec<_>>();

        let total = shares.iter().map(|(_, share)| share).sum::<u64>();

        Box::new(shares.into_iter().map(move |(user_id, share)| {
            (
                user_id,
                spendable_tokens_per_user
                    .min((share as f32 / total as f32 * spendable_tokens as f32) as Token),
            )
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::env::tests::pr;
    use crate::tests::{create_user, insert_balance};
    use crate::STATE;

    // Guards the upgrade path: a pre-avatar stable-memory record has no `avatar` key in its
    // cbor map. Without #[serde(default)] on User.avatar, post_upgrade deserialization would
    // trap. A plain round-trip does NOT catch this — we must deserialize a map lacking the key.
    #[test]
    fn test_user_deserializes_without_avatar_key() {
        let user = User::new(pr(7), 7, 0, "old".into());
        let bytes = serde_cbor::to_vec(&user).unwrap();
        let mut value: serde_cbor::Value = serde_cbor::from_slice(&bytes).unwrap();
        match &mut value {
            serde_cbor::Value::Map(map) => {
                let removed = map.remove(&serde_cbor::Value::Text("avatar".into()));
                assert!(
                    removed.is_some(),
                    "avatar key should be present before removal"
                );
            }
            _ => panic!("user did not serialize as a cbor map"),
        }
        let trimmed = serde_cbor::to_vec(&value).unwrap();
        let restored: User = serde_cbor::from_slice(&trimmed).unwrap();
        assert_eq!(restored.avatar, None);
    }

    #[test]
    fn test_who_sees_a_post() {
        STATE.with(|cell| cell.replace(Default::default()));
        mutate(|state| {
            state.memory.init_test_api();
            let author = create_user(state, pr(0));
            let reader = create_user(state, pr(1));
            let controller = create_user(state, pr(2));
            let arbiter = create_user(state, pr(3));
            state.users.get_mut(&arbiter).unwrap().arbiter = true;
            for (name, id) in [("HERE", controller), ("THERE", author)] {
                let realm = Realm {
                    controllers: BTreeSet::from([id]),
                    ..Default::default()
                };
                state.realms.insert(name.into(), realm);
            }
            assert!(state.toggle_realm_membership(pr(0), "HERE".into()));
            let id = Post::create(
                state,
                "About #Abc".into(),
                &[],
                pr(0),
                0,
                None,
                Some("HERE".into()),
                None,
            )
            .unwrap();
            // On the home page, in its realm, in another realm, opened.
            let sees = |state: &State, user: UserId| {
                let (user, post) = (&state.users[&user], Post::get(state, &id).unwrap());
                let tab = |realm: Option<&str>| {
                    user.tab_filter(state, realm.map(|name| name.to_string()).as_ref())(post)
                };
                [
                    tab(None),
                    tab(Some("HERE")),
                    tab(Some("THERE")),
                    user.can_open(state, post),
                ]
            };
            fn toggle(state: &mut State, user: UserId, filter: &str, value: &str) {
                let user = state.users.get_mut(&user).unwrap();
                user.toggle_filter(filter.into(), value.into()).unwrap();
            }
            let author_id = author.to_string();
            assert_eq!(sees(state, reader), [true; 4]);

            for (filter, value, expected) in [
                ("realm", "HERE", [false, true, false, true]),
                ("tag", "aBC", [false, false, false, true]),
                ("user", author_id.as_str(), [false, false, false, true]),
            ] {
                toggle(state, reader, filter, value);
                assert_eq!(sees(state, reader), expected, "{}", filter);
                toggle(state, reader, filter, value);
                assert_eq!(sees(state, reader), [true; 4]);
            }

            // The noise filter is for the home page only, and people we follow pass it.
            state.users.get_mut(&reader).unwrap().filters.noise.age_days = 10;
            assert_eq!(sees(state, reader), [false, true, true, true]);
            let user = state.users.get_mut(&reader).unwrap();
            user.followees.insert(author);
            assert_eq!(sees(state, reader), [true; 4]);
            // Following somebody doesn't outweigh a block.
            let user = state.users.get_mut(&reader).unwrap();
            user.filters.noise.age_days = 0;
            user.blacklist.insert(author);
            assert_eq!(sees(state, reader), [false; 4]);

            // Controllers see everything in their own realm.
            state
                .users
                .get_mut(&controller)
                .unwrap()
                .blacklist
                .insert(author);
            toggle(state, controller, "tag", "abc");
            toggle(state, controller, "realm", "HERE");
            assert_eq!(sees(state, controller), [false, true, false, true]);

            // Arbiters can open a reported post as long as the report is open.
            state
                .users
                .get_mut(&arbiter)
                .unwrap()
                .blacklist
                .insert(author);
            assert_eq!(sees(state, arbiter), [false; 4]);
            for (closed, expected) in [(false, true), (true, false)] {
                Post::mutate(state, &id, |post| {
                    post.report = Some(Report {
                        closed,
                        ..Default::default()
                    });
                    Ok(())
                })
                .unwrap();
                assert_eq!(sees(state, arbiter), [false, false, false, expected]);
                assert_eq!(sees(state, reader), [false; 4]);
            }

            // The same for the posts of a reported user.
            for (report, expected) in [(None, false), (Some(false), true), (Some(true), false)] {
                state.users.get_mut(&author).unwrap().report = report.map(|closed| Report {
                    closed,
                    ..Default::default()
                });
                assert_eq!(
                    state.users[&arbiter].judges(&state.users[&author]),
                    expected
                );
                assert!(!state.users[&reader].judges(&state.users[&author]));
            }

            // Everybody sees their own posts.
            toggle(state, author, "tag", "abc");
            toggle(state, author, "realm", "HERE");
            assert_eq!(sees(state, author), [true; 4]);
        });
    }

    #[test]
    fn test_muted_hashtags() {
        let mut user = User::new(pr(0), 0, 0, "test".into());
        let toggle = |user: &mut User, tag: &str| user.toggle_filter("tag".into(), tag.into());
        let tags = |user: &User| user.filters.tags.iter().cloned().collect::<Vec<_>>();
        // All spellings go at once, a new one is stored the way it was typed.
        user.filters.tags = BTreeSet::from(["Bitcoin".into(), "bitcoin".into()]);
        toggle(&mut user, "BITCOIN").unwrap();
        assert!(user.filters.tags.is_empty());
        toggle(&mut user, "BitCoin").unwrap();
        assert_eq!(tags(&user), ["BitCoin"]);

        // Muting a hashtag ends following it, and the other way around.
        assert!(user.toggle_following_feed(vec!["eth".into()]).unwrap());
        assert!(user
            .toggle_following_feed(vec!["art".into(), "bitcoin".into()])
            .unwrap());
        assert!(user.filters.tags.is_empty());
        toggle(&mut user, "Bitcoin").unwrap();
        assert_eq!(user.feeds, [BTreeSet::from(["eth".to_string()])]);

        // Limited in characters like the hashtags of posts.
        toggle(&mut user, &"ж".repeat(30)).unwrap();
        assert!(toggle(&mut user, &"ж".repeat(31)).is_err());
        user.filters.tags = (0..1000).map(|i| format!("Tag{}", i)).collect();
        assert!(toggle(&mut user, "new").is_err());
        toggle(&mut user, "tag7").unwrap();
        assert_eq!(user.filters.tags.len(), 999);
        toggle(&mut user, "new").unwrap();
    }

    #[test]
    fn test_user_filters() {
        let user = User::new(pr(0), 0, 0, "test".into());
        assert!(user.get_filter().passes(&UserFilter::default()));

        assert!(!UserFilter {
            age_days: 12,
            safe: false,
            balance: 333,
            num_followers: 34,
            downvotes: 0,
        }
        .passes(&UserFilter {
            age_days: 7,
            downvotes: 0,
            safe: true,
            balance: 1,
            num_followers: 0
        }));

        assert!(UserFilter {
            age_days: 12,
            downvotes: 0,
            safe: false,
            balance: 333,
            num_followers: 34
        }
        .passes(&UserFilter {
            age_days: 7,
            safe: false,
            downvotes: 0,
            balance: 1,
            num_followers: 0
        }));

        assert!(UserFilter {
            age_days: 12,
            downvotes: 0,
            safe: true,
            balance: 333,
            num_followers: 34
        }
        .passes(&UserFilter {
            age_days: 7,
            safe: true,
            downvotes: 0,
            balance: 1,
            num_followers: 0
        }));

        assert!(!UserFilter {
            age_days: 12,
            safe: true,
            downvotes: 0,
            balance: 333,
            num_followers: 34
        }
        .passes(&UserFilter {
            age_days: 7,
            safe: false,
            downvotes: 0,
            balance: 777,
            num_followers: 0
        }));

        assert!(UserFilter {
            age_days: 12,
            safe: true,
            downvotes: 0,
            balance: 333,
            num_followers: 34
        }
        .passes(&UserFilter {
            age_days: 7,
            safe: false,
            downvotes: 0,
            balance: 1,
            num_followers: 0
        }));

        assert!(!UserFilter {
            age_days: 12,
            safe: true,
            downvotes: 7,
            balance: 333,
            num_followers: 34
        }
        .passes(&UserFilter {
            age_days: 7,
            safe: false,
            downvotes: 5,
            balance: 1,
            num_followers: 0
        }));
    }

    #[test]
    // check that we cannot donate more tokens than rewards / ratio even if the balance would allow
    fn test_mintable_tokens_with_balance_higher_than_karma() {
        let state = &mut State::default();
        let donor_id = create_user(state, pr(0));
        let u1 = create_user(state, pr(1));
        let u2 = create_user(state, pr(2));
        let u3 = create_user(state, pr(3));
        let u4 = create_user(state, pr(4));
        insert_balance(state, pr(255), 20000000);
        insert_balance(state, pr(0), 600000); // spendable tokens
        insert_balance(state, pr(1), 9900);
        insert_balance(state, pr(2), 24900);
        insert_balance(state, pr(3), 49900);
        insert_balance(state, pr(4), 100000);
        assert_eq!(state.minting_ratio(), 4);
        let bob = state.users.get_mut(&donor_id).unwrap();

        bob.karma_donations.insert(u1, 330);
        bob.karma_donations.insert(u2, 660);
        bob.karma_donations.insert(u3, 990);
        bob.karma_donations.insert(u4, 1020);
        let mintable_tokens = state
            .users
            .get(&donor_id)
            .unwrap()
            .mintable_tokens(state, 1, false)
            .collect::<BTreeMap<_, _>>();
        assert_eq!(mintable_tokens.len(), 4);

        assert_eq!(mintable_tokens.get(&u1).unwrap(), &9027);
        assert_eq!(mintable_tokens.get(&u2).unwrap(), &17361);
        assert_eq!(mintable_tokens.get(&u3).unwrap(), &25000);
        assert_eq!(mintable_tokens.get(&u4).unwrap(), &23611);
        assert_eq!(
            mintable_tokens.values().sum::<u64>(),
            300000 / state.minting_ratio() - 1
        );

        // test the mintable tokens cap
        insert_balance(state, pr(0), 22000000);
        let bob = state.users.get_mut(&donor_id).unwrap();

        bob.karma_donations.clear();
        bob.karma_donations.insert(u1, 15000000);
        let mintable_tokens = state
            .users
            .get(&donor_id)
            .unwrap()
            .mintable_tokens(state, 1, false)
            .collect::<BTreeMap<_, _>>();
        assert_eq!(
            mintable_tokens.get(&u1).unwrap(),
            &(12000000 / state.minting_ratio())
        );
    }

    #[test]
    // check that we cannot donate more tokens than balance / ratio even if donated rewards was high
    fn test_mintable_tokens_with_karma_higher_than_balance() {
        let state = &mut State::default();
        let donor_id = create_user(state, pr(0));
        let u1 = create_user(state, pr(1));
        let u2 = create_user(state, pr(2));
        let u3 = create_user(state, pr(3));
        let u4 = create_user(state, pr(4));
        insert_balance(state, pr(255), 20000000);
        insert_balance(state, pr(0), 60000); // spendable tokens
        insert_balance(state, pr(1), 9900);
        insert_balance(state, pr(2), 24900);
        insert_balance(state, pr(3), 49900);
        insert_balance(state, pr(4), 100000);
        assert_eq!(state.minting_ratio(), 4);
        let bob = state.users.get_mut(&donor_id).unwrap();

        bob.karma_donations.insert(u1, 330);
        bob.karma_donations.insert(u2, 660);
        bob.karma_donations.insert(u3, 990);
        bob.karma_donations.insert(u4, 1020);
        let mintable_tokens = state
            .users
            .get(&donor_id)
            .unwrap()
            .mintable_tokens(state, 1, false)
            .collect::<BTreeMap<_, _>>();
        assert_eq!(mintable_tokens.len(), 4);

        assert_eq!(mintable_tokens.get(&u1).unwrap(), &1805);
        assert_eq!(mintable_tokens.get(&u2).unwrap(), &3472);
        assert_eq!(mintable_tokens.get(&u3).unwrap(), &5000);
        assert_eq!(mintable_tokens.get(&u4).unwrap(), &4722);

        assert_eq!(
            mintable_tokens.values().sum::<u64>(),
            60000 / state.minting_ratio() - 1
        );
    }

    #[test]
    fn test_mintable_tokens_with_user_share() {
        let state = &mut State::default();
        let donor_id = create_user(state, pr(0));
        let u1 = create_user(state, pr(1));
        let u2 = create_user(state, pr(2));
        let u3 = create_user(state, pr(3));
        let u4 = create_user(state, pr(4));
        insert_balance(state, pr(255), 20000000);
        insert_balance(state, pr(0), 600000); // spendable tokens
        insert_balance(state, pr(1), 9900);
        insert_balance(state, pr(2), 24900);
        insert_balance(state, pr(3), 49900);
        insert_balance(state, pr(4), 100000);
        assert_eq!(state.minting_ratio(), 4);
        let bob = state.users.get_mut(&donor_id).unwrap();

        bob.karma_donations.insert(u1, 330);
        bob.karma_donations.insert(u2, 660);
        bob.karma_donations.insert(u3, 990);
        bob.karma_donations.insert(u4, 1020);
        let mintable_tokens = state
            .users
            .get(&donor_id)
            .unwrap()
            .mintable_tokens(state, 10, false)
            .collect::<BTreeMap<_, _>>();
        assert_eq!(mintable_tokens.len(), 4);

        assert_eq!(mintable_tokens.get(&u1).unwrap(), &7500);
        assert_eq!(mintable_tokens.get(&u2).unwrap(), &7500);
        assert_eq!(mintable_tokens.get(&u3).unwrap(), &7500);
        assert_eq!(mintable_tokens.get(&u4).unwrap(), &7500);
    }

    #[test]
    fn test_change_credits() {
        let mut u = User::new(pr(1), 66, 0, Default::default());
        u.cycles = 100;
        assert!(u.change_credits(55, CreditsDelta::Plus, "").is_ok());
        assert_eq!(u.credits(), 155);
        assert!(u.change_credits(156, CreditsDelta::Minus, "").is_err());
        assert!(u.change_credits(155, CreditsDelta::Minus, "").is_ok());
        assert_eq!(u.credits(), 0);
    }

    #[test]
    fn test_isqrt() {
        // Test basic cases
        assert_eq!(User::isqrt(0), 0);
        assert_eq!(User::isqrt(1), 1);
        assert_eq!(User::isqrt(4), 2);
        assert_eq!(User::isqrt(9), 3);
        assert_eq!(User::isqrt(16), 4);
        assert_eq!(User::isqrt(100), 10);
        assert_eq!(User::isqrt(10000), 100);
        assert_eq!(User::isqrt(1000000), 1000);

        // Test non-perfect squares (should floor)
        assert_eq!(User::isqrt(2), 1);
        assert_eq!(User::isqrt(3), 1);
        assert_eq!(User::isqrt(5), 2);
        assert_eq!(User::isqrt(99), 9);
        assert_eq!(User::isqrt(101), 10);

        // Test large numbers
        assert_eq!(User::isqrt(1_000_000_000_000), 1_000_000);
    }

    #[test]
    fn test_icbrt() {
        // Test basic cases
        assert_eq!(User::icbrt(0), 0);
        assert_eq!(User::icbrt(1), 1);
        assert_eq!(User::icbrt(8), 2);
        assert_eq!(User::icbrt(27), 3);
        assert_eq!(User::icbrt(64), 4);
        assert_eq!(User::icbrt(125), 5);
        assert_eq!(User::icbrt(1000), 10);
        assert_eq!(User::icbrt(1000000), 100);

        // Test non-perfect cubes (should floor)
        assert_eq!(User::icbrt(2), 1);
        assert_eq!(User::icbrt(7), 1);
        assert_eq!(User::icbrt(9), 2);
        assert_eq!(User::icbrt(26), 2);
        assert_eq!(User::icbrt(28), 3);
        assert_eq!(User::icbrt(999), 9);
        assert_eq!(User::icbrt(1001), 10);

        // Test large numbers
        assert_eq!(User::icbrt(1_000_000_000_000), 10_000);

        // Test very large numbers (max scaled_ratio is ~10^22)
        // This tests the overflow-safe n/x/x approach
        assert_eq!(User::icbrt(10_000_000_000_000_000_000_000), 21544346); // cbrt(10^22)
    }

    #[test]
    fn test_calculate_effective_cap_equal_to_max_holder() {
        let state = &mut State::default();
        let user_id = create_user(state, pr(1));
        insert_balance(state, pr(1), 1000000); // 10,000 tokens (base=100)
        state.max_holder_tokens = 1000000; // same as user

        let user = state.users.get(&user_id).unwrap();
        let cap = user.calculate_effective_cap(state);

        // sixth_root(1) = 1, so cap should equal standard cap
        assert_eq!(cap, CONFIG.max_spendable_tokens);
    }

    #[test]
    fn test_calculate_effective_cap_one_sixty_fourth_of_max_holder() {
        let state = &mut State::default();
        // Create dummy users to get past IDs 0, 1, 2 (which are excluded)
        create_user(state, pr(0));
        create_user(state, pr(1));
        create_user(state, pr(2));
        // Use 1/64 ratio: 100 tokens vs 6400 tokens (both at or below 1200 threshold)
        let user_id = create_user(state, pr(3));
        insert_balance(state, pr(3), 10000); // 100 tokens (base=100)
        state.max_holder_tokens = 640000; // 6400 tokens

        let user = state.users.get(&user_id).unwrap();
        let cap = user.calculate_effective_cap(state);

        // sixth_root(1/64) = sixth_root(1/2^6) = 1/2, so cap should be half of standard
        assert_eq!(cap, CONFIG.max_spendable_tokens / 2);
    }

    #[test]
    fn test_calculate_effective_cap_one_4096th_of_max_holder() {
        let state = &mut State::default();
        // Create dummy users to get past IDs 0, 1, 2
        create_user(state, pr(0));
        create_user(state, pr(1));
        create_user(state, pr(2));
        let user_id = create_user(state, pr(3));
        // Use 1/4096 ratio: 10 tokens vs 40960 tokens
        // 4096 = 2^12, so sixth_root(1/4096) = 1/2^2 = 1/4
        insert_balance(state, pr(3), 1000); // 10 tokens
        state.max_holder_tokens = 4096000; // 40960 tokens

        let user = state.users.get(&user_id).unwrap();
        let cap = user.calculate_effective_cap(state);

        // sixth_root(1/4096) = 1/4, so cap should be quarter of standard
        assert_eq!(cap, CONFIG.max_spendable_tokens / 4);
    }

    #[test]
    fn test_calculate_effective_cap_zero_balance() {
        let state = &mut State::default();
        // Create dummy users to get past IDs 0, 1, 2
        create_user(state, pr(0));
        create_user(state, pr(1));
        create_user(state, pr(2));
        let user_id = create_user(state, pr(3));
        // User has 0 tokens
        state.max_holder_tokens = 1000000;

        let user = state.users.get(&user_id).unwrap();
        let cap = user.calculate_effective_cap(state);

        // sixth_root(0) = 0, so cap should be 0
        assert_eq!(cap, 0);
    }

    #[test]
    fn test_calculate_effective_cap_zero_max_holder_fallback() {
        let state = &mut State::default();
        let user_id = create_user(state, pr(1));
        insert_balance(state, pr(1), 100000);
        state.max_holder_tokens = 0; // Edge case: no max holder

        let user = state.users.get(&user_id).unwrap();
        let cap = user.calculate_effective_cap(state);

        // Should fallback to standard cap
        assert_eq!(cap, CONFIG.max_spendable_tokens);
    }

    #[test]
    fn test_calculate_effective_cap_users_0_and_2_get_standard() {
        let state = &mut State::default();

        // Create users 0 and 2 specifically
        state
            .new_user(pr(0), 0, "user0".to_string(), Some(1000))
            .unwrap();
        state
            .new_user(pr(1), 0, "user1".to_string(), Some(1000))
            .unwrap();
        state
            .new_user(pr(2), 0, "user2".to_string(), Some(1000))
            .unwrap();

        // Give them small balances
        insert_balance(state, pr(0), 1000); // tiny balance
        insert_balance(state, pr(2), 1000); // tiny balance
        state.max_holder_tokens = 10000000; // huge max holder

        // Users 0 and 2 should get standard cap regardless of balance
        let user0 = state.users.get(&0).unwrap();
        let user2 = state.users.get(&2).unwrap();

        assert_eq!(
            user0.calculate_effective_cap(state),
            CONFIG.max_spendable_tokens
        );
        assert_eq!(
            user2.calculate_effective_cap(state),
            CONFIG.max_spendable_tokens
        );
    }

    #[test]
    fn test_calculate_effective_cap_with_tier_bonus() {
        let state = &mut State::default();
        // Create dummy users to get past IDs 0, 1, 2
        create_user(state, pr(0));
        create_user(state, pr(1));
        create_user(state, pr(2));
        let user_id = create_user(state, pr(3));
        let base = crate::env::token::base();

        // User has 3600 tokens (3 tiers above 1200)
        insert_balance(state, pr(3), 3600 * base);
        state.max_holder_tokens = 3600 * base; // They are max holder

        let user = state.users.get(&user_id).unwrap();
        let cap = user.calculate_effective_cap(state);

        // Base cap = standard (sixth_root(1) = 1)
        // Tier bonus = floor((3600 - 1200) / 1200) * 200 = 2 * 200 = 400 tokens
        let expected = CONFIG.max_spendable_tokens + (400 * base);
        assert_eq!(cap, expected);
    }

    #[test]
    fn test_calculate_effective_cap_no_tier_bonus_below_1200() {
        let state = &mut State::default();
        let user_id = create_user(state, pr(1));
        let base = crate::env::token::base();

        // User has exactly 1200 tokens (no tier bonus)
        insert_balance(state, pr(1), 1200 * base);
        state.max_holder_tokens = 1200 * base;

        let user = state.users.get(&user_id).unwrap();
        let cap = user.calculate_effective_cap(state);

        // No tier bonus at exactly 1200
        assert_eq!(cap, CONFIG.max_spendable_tokens);
    }

    #[test]
    fn test_update_max_holder_excludes_users_0_and_2() {
        let state = &mut State::default();

        // Create users 0, 1, 2, 3
        state
            .new_user(pr(0), 0, "user0".to_string(), Some(1000))
            .unwrap();
        state
            .new_user(pr(1), 0, "user1".to_string(), Some(1000))
            .unwrap();
        state
            .new_user(pr(2), 0, "user2".to_string(), Some(1000))
            .unwrap();
        state
            .new_user(pr(3), 0, "user3".to_string(), Some(1000))
            .unwrap();

        // User 0 has most tokens but should be excluded
        insert_balance(state, pr(0), 10000000);
        // User 2 has second most but should also be excluded
        insert_balance(state, pr(2), 5000000);
        // User 1 has third most and should be the max holder
        insert_balance(state, pr(1), 1000000);
        // User 3 has least
        insert_balance(state, pr(3), 500000);

        state.update_max_holder();

        // Max holder should be user 1's balance (1000000), not user 0 or 2
        assert_eq!(state.max_holder_tokens, 1000000);
    }

    #[test]
    fn test_mintable_tokens_with_effective_cap() {
        let state = &mut State::default();
        // Create dummy users to get past IDs 0, 1, 2
        create_user(state, pr(0));
        create_user(state, pr(1));
        create_user(state, pr(2));
        let donor_id = create_user(state, pr(3)); // ID 3
        let recipient_id = create_user(state, pr(4)); // ID 4
        let base = crate::env::token::base();

        // Set up max holder with large balance
        insert_balance(state, pr(255), 48000000); // 480,000 tokens
        state.max_holder_tokens = 48000000;

        // Donor has 25% of max holder = 120,000 tokens (12,000,000 raw)
        // sixth_root(0.25): cbrt(250B)=6299, sqrt(6299)=79
        // base_cap = 12,000,000 * 79 / 100 = 9,480,000
        // tier_bonus = floor((120000 - 1200) / 1200) * 200 = 99 * 200 = 19800 tokens = 1,980,000 raw
        // total effective_cap = 9,480,000 + 1,980,000 = 11,460,000
        // Donor balance (12,000,000) > effective_cap (11,460,000), so cap-limited
        insert_balance(state, pr(3), 12000000); // 120,000 tokens

        // Give donor lots of karma to donate (more than cap)
        let donor = state.users.get_mut(&donor_id).unwrap();
        donor.karma_donations.insert(recipient_id, 100000000);

        let mintable = state
            .users
            .get(&donor_id)
            .unwrap()
            .mintable_tokens(state, 1, false)
            .collect::<BTreeMap<_, _>>();

        // Effective cap = 11,460,000 (6th root is gentler than sqrt)
        let ratio = state.minting_ratio();
        let expected_cap = 9480000 + (99 * 200 * base); // base_cap + tier_bonus
        let expected = expected_cap / ratio;
        assert_eq!(mintable.get(&recipient_id).unwrap(), &expected);
    }

    #[test]
    fn test_mintable_tokens_zero_cap_for_zero_balance() {
        let state = &mut State::default();
        let donor_id = create_user(state, pr(1));
        let recipient_id = create_user(state, pr(2));

        // Set up max holder
        insert_balance(state, pr(255), 20000000);
        state.max_holder_tokens = 20000000;

        // Donor has 0 tokens (effective cap = 0)
        // Don't insert any balance for donor

        // Give donor karma to donate
        let donor = state.users.get_mut(&donor_id).unwrap();
        donor.karma_donations.insert(recipient_id, 10000);

        let mintable = state
            .users
            .get(&donor_id)
            .unwrap()
            .mintable_tokens(state, 1, false)
            .collect::<BTreeMap<_, _>>();

        // With 0 balance, effective cap is 0, so nothing should be minted
        assert!(mintable.is_empty() || *mintable.get(&recipient_id).unwrap_or(&0) == 0);
    }
}
