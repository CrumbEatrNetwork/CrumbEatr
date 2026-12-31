use std::borrow::Cow;
use std::cell::UnsafeCell;
use std::cmp::{Ordering, PartialOrd};

use super::reports::ReportState;
use super::*;
use super::{
    storage::{Position, Storage},
    user::UserId,
};
use crate::reports::Report;
use crate::{mutate, performance_counter};
use serde::{Deserialize, Serialize};

thread_local! {
    static CACHE: UnsafeCell<BTreeMap<PostId, Box<Post>>> = Default::default();
}

// This is a static cache that is only populated during one queries's life cycle. The reason why it's
// needed is that `Post::get` always returns a reference to a post. But when we load an archived
// post, we read raw bytes from the stable memory and deserialize them into a value. To return a
// reference to that value, we need to anchor it somewhere on the heap. This is where we need our
// cache. But we also _cannot_ store posts inside the cache directly, because any mutation of the
// cache within a query life cycle will restructure the hash map and hence break all references.
// To work around this issue, we go through one level of indirection and box all posts (put them on
// to the heap) and then only add the pointers to the boxed value into the cache. This way,
// when we get a reference to a post and dereference twice, we get a stable reference.
fn cache<'a>() -> &'a mut BTreeMap<PostId, Box<Post>> {
    CACHE.with(|cell| unsafe { &mut *cell.get() })
}

/// Must only be called if there are no references to cached posts, hence outside of `read` and
/// `mutate`.
pub(crate) fn clear_cache() {
    cache().clear();
}

pub type PostId = u64;

/// Images from this host and its subdomains are exempt from external image charges.
const FREE_IMAGE_HOST: &str = "tenor.com";

/// The shortest and the longest duration of a poll in hours.
const POLL_DURATION_HOURS: std::ops::RangeInclusive<u64> = 24..=7 * 24;
const POLL_OPTIONS: std::ops::RangeInclusive<usize> = 2..=20;

/// Anonymous votes are stored as numbers from here down, no user ever has one of them. The page can
/// read numbers up to 2^53 - 1 exactly, and uses that one for a vote it shows ahead of our answer.
const ANONYMOUS_VOTE: UserId = (1 << 53) - 2;

/// Returns the URLs of all images in the markdown text that are not stored by us: `![alt](url)`,
/// `![alt](<url>)`, `![alt](url "title")`.
///
/// The frontend uses the same algorithm (see `externalImages` in `common.tsx`) and only shows those
/// external images that are returned by it. Always change both of them.
pub fn external_images(body: &str) -> BTreeSet<String> {
    let whitespace = [' ', '\t', '\n', '\r'];
    let mut urls = BTreeSet::new();
    let mut rest = body;
    while let Some(start) = rest.find("![") {
        rest = &rest[start + 2..];
        let Some(destination) = rest.find("](") else {
            break;
        };
        rest = rest[destination + 2..].trim_start_matches(whitespace);
        let end = if let Some(bracketed) = rest.strip_prefix('<') {
            rest = bracketed;
            rest.find(['>', '\n'])
        } else {
            let mut depth = 0;
            rest.find(|c| {
                match c {
                    '(' => depth += 1,
                    ')' if depth == 0 => return true,
                    ')' => depth -= 1,
                    _ => {}
                }
                whitespace.contains(&c)
            })
        };
        let (url, remaining) = rest.split_at(end.unwrap_or(rest.len()));
        rest = remaining;
        let scheme = url.split("://").next().unwrap_or_default();
        if scheme.len() < url.len()
            && (scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https"))
        {
            urls.insert(url.to_string());
        }
    }
    urls
}

/// Returns the number of external images the user has to pay for.
fn paid_images<'a>(mut urls: impl Iterator<Item = &'a String>) -> Credits {
    let mut count = 0;
    for url in &mut urls {
        // Everything but a plain host name is suspicious here, for example user names or ports.
        let host = url
            .split("://")
            .nth(1)
            .and_then(|rest| rest.split('/').next())
            .unwrap_or_default()
            .to_ascii_lowercase();
        let free = host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
            && (host == FREE_IMAGE_HOST || host.ends_with(&format!(".{}", FREE_IMAGE_HOST)));
        if !free {
            count += 1;
        }
    }
    count
}

/// Removes repeated images, otherwise we'd have to store them multiple times.
pub fn unique_blobs(mut blobs: Vec<(String, Blob)>) -> Vec<(String, Blob)> {
    let mut ids = BTreeSet::new();
    blobs.retain(|(id, _)| ids.insert(id.clone()));
    blobs
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct Poll {
    pub options: Vec<String>,
    pub votes: BTreeMap<u16, BTreeSet<UserId>>,
    pub deadline: u64,
    #[serde(default)]
    pub voters: BTreeSet<UserId>,
    #[serde(default)]
    pub weighted_by_karma: BTreeMap<u16, i64>,
    #[serde(default)]
    pub weighted_by_tokens: BTreeMap<u16, Token>,
}

impl Poll {
    // Saturates because there was no limit for the duration in the past.
    fn end(&self, start: Time) -> Time {
        start.saturating_add(self.deadline.saturating_mul(HOUR))
    }

    /// Checks the settings of a new poll.
    fn validate(&self) -> Result<(), String> {
        if !POLL_OPTIONS.contains(&self.options.len()) {
            return Err(format!(
                "a poll needs between {} and {} options",
                POLL_OPTIONS.start(),
                POLL_OPTIONS.end()
            ));
        }
        if self.options.iter().any(|option| option.trim().is_empty()) {
            return Err("poll options can't be empty".into());
        }
        if !POLL_DURATION_HOURS.contains(&self.deadline) {
            return Err("a poll has to be open between 1 and 7 days".into());
        }
        Ok(())
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub enum Extension {
    Poll(Poll),
    Proposal(u32),
    Repost(PostId),
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct Post {
    pub id: PostId,
    pub body: String,
    pub user: UserId,
    timestamp: u64,
    pub children: Vec<PostId>,
    pub parent: Option<PostId>,
    pub watchers: BTreeSet<UserId>,
    pub tags: BTreeSet<String>,
    pub reactions: BTreeMap<u16, BTreeSet<UserId>>,
    pub patches: Vec<(u64, String)>,
    pub files: BTreeMap<String, Position>,
    pub tree_size: u32,
    pub tree_update: u64,
    pub report: Option<Report>,
    pub tips: Vec<(UserId, u64)>,
    pub extension: Option<Extension>,
    pub realm: Option<String>,
    pub hashes: Vec<String>,

    #[serde(default)]
    pub reposts: Vec<PostId>,
    #[serde(default)]
    heat: u32,

    #[serde(skip)]
    pub archived: bool,
}

impl PartialEq for Post {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id
    }
}

impl PartialOrd for Post {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.id.cmp(&other.id))
    }
}

impl Post {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        user: UserId,
        tags: BTreeSet<String>,
        body: String,
        timestamp: u64,
        parent: Option<PostId>,
        mut extension: Option<Extension>,
        realm: Option<String>,
        heat: u32,
    ) -> Self {
        // initialize all extensions properly
        if let Some(Extension::Poll(poll)) = &mut extension {
            poll.votes.clear();
            poll.voters.clear();
            poll.weighted_by_karma.clear();
            poll.weighted_by_tokens.clear();
        };

        Self {
            id: 0,
            tags,
            body: body.trim().into(),
            user,
            timestamp,
            children: Default::default(),
            watchers: [user].iter().cloned().collect(),
            reactions: Default::default(),
            parent,
            patches: Default::default(),
            files: Default::default(),
            tips: Default::default(),
            hashes: Default::default(),
            reposts: Default::default(),
            tree_size: 0,
            tree_update: timestamp,
            report: None,
            extension,
            archived: false,
            realm,
            heat,
        }
    }

    pub fn creation_timestamp(&self) -> u64 {
        self.timestamp
    }

    // Return post's original timestamp, either by taking the minimum from the edits or the one
    // assigned to `timestamp`.
    pub fn timestamp(&self) -> u64 {
        self.patches
            .iter()
            .map(|(timestamp, _)| timestamp)
            .min()
            .copied()
            .unwrap_or(self.timestamp)
    }

    pub fn toggle_following(&mut self, user_id: UserId) -> bool {
        if self.watchers.contains(&user_id) {
            self.watchers.remove(&user_id);
            return false;
        }
        self.watchers.insert(user_id);
        true
    }

    pub fn vote_on_poll(
        &mut self,
        user_id: UserId,
        user_realms: Vec<String>,
        time: u64,
        vote: u16,
        anonymously: bool,
    ) -> Result<(), String> {
        if let Some(realm) = self.realm.as_ref() {
            if !user_realms.contains(realm) {
                return Err(format!("you're not in realm {}", realm));
            }
        }
        let timestamp = self.timestamp();
        if let Some(Extension::Poll(poll)) = self.extension.as_mut() {
            if poll.options.len() as u16 <= vote {
                return Err("invalid vote".into());
            }
            let end = poll.end(timestamp);
            if time > end {
                return Err("poll expired".into());
            }

            // if user voted already, check the conditions
            if poll.voters.contains(&user_id) {
                // if the voter voted unanonymously
                if poll.votes.values().flatten().any(|id| id == &user_id) {
                    // check if the user can still re-vote
                    if time + CONFIG.poll_revote_deadline_hours * HOUR >= end {
                        return Err("your vote cannot be changed anymore".into());
                    }
                    poll.votes.values_mut().for_each(|votes| {
                        votes.remove(&user_id);
                    });
                } else {
                    return Err("anonymous votes cannot be changed".into());
                }
            }
            poll.voters.insert(user_id);
            let votes = poll.votes.entry(vote).or_default();
            let mut id = user_id;
            if anonymously {
                // The first number this option doesn't hold yet, so that each vote counts. All
                // options start with the same one: the numbers only say how many there are.
                id = ANONYMOUS_VOTE;
                while votes.contains(&id) {
                    id -= 1;
                }
            }
            votes.insert(id);
        }
        Ok(())
    }

    pub fn valid(&self, blobs: &[(String, Blob)]) -> Result<(), String> {
        if self.body.is_empty() || self.body.chars().count() > CONFIG.max_post_length {
            return Err("invalid post content".into());
        }

        // Validate edit patches - each patch must not exceed max post length
        if self
            .patches
            .iter()
            .any(|(_, p)| p.len() > CONFIG.max_post_length)
        {
            return Err("invalid edit patch".into());
        }

        // Validate poll options total length (max 300 characters combined)
        if let Some(Extension::Poll(poll)) = self.extension.as_ref() {
            if poll.options.iter().map(|o| o.len()).sum::<usize>() > 300 {
                return Err("poll too long".into());
            }
        }

        if !blobs.iter().all(|(id, blob)| valid_blob(id, blob)) {
            return Err("invalid blobs".into());
        }

        // Validate mention count (max 100 per post)
        let mention_count = user_handles(CONFIG.max_tag_length, &self.body).len();
        if mention_count > 100 {
            return Err("Too many mentions (max 100 per post)".into());
        }

        Ok(())
    }

    // Files are stored under the key `<blob id>@<bucket id>`.
    fn has_blob(&self, blob_id: &str) -> bool {
        self.files
            .keys()
            .any(|key| key.split('@').next() == Some(blob_id))
    }

    pub async fn save_blobs(post_id: PostId, blobs: Vec<(String, Blob)>) -> Result<(), String> {
        for (id, blob) in blobs {
            match Storage::write_to_bucket(blob.as_slice()).await {
                Ok((bucket_id, offset)) => mutate(|state| {
                    state.add_file(
                        &post_id,
                        format!("{}@{}", id, bucket_id),
                        (offset, blob.len()),
                    )
                }),
                Err(err) => {
                    let msg = format!("Couldn't write a blob to bucket: {:?}", err);
                    mutate(|state| state.logger.error(&msg));
                    Err(err)
                }
            }?
        }
        Ok(())
    }

    /// Deletes the post if the report was confirmed and returns its files in this case.
    pub fn vote_on_report(
        &mut self,
        arbiters: usize,
        arbiter: UserId,
        confirmed: bool,
    ) -> Result<BTreeMap<String, Position>, String> {
        if self.user == arbiter {
            return Err("no voting on own posts".into());
        }
        let report = self.report.as_mut().ok_or("no report found".to_string())?;
        if let ReportState::Confirmed = report.vote(arbiters, arbiter, confirmed)? {
            return Ok(self.delete(vec![self.body.clone()]));
        }
        Ok(Default::default())
    }

    pub fn is_deleted(&self) -> bool {
        !self.hashes.is_empty()
    }

    /// Returns the files of the post, because they are stored in a different canister and have to be
    /// erased there.
    #[must_use]
    pub fn delete(&mut self, versions: Vec<String>) -> BTreeMap<String, Position> {
        self.body.clear();
        self.patches.clear();
        self.tags.clear();
        self.extension = None;
        self.hashes = versions
            .into_iter()
            .map(|value| {
                let mut hasher = Sha256::new();
                hasher.update(value.as_bytes());
                format!("{:x}", hasher.finalize())
            })
            .collect();
        if let Some(report) = self.report.as_mut() {
            report.closed = true;
        }
        std::mem::take(&mut self.files)
    }

    pub fn costs(&self, state: &State, blobs: usize) -> Credits {
        CONFIG.post_cost
            + state.tags_cost(Box::new(self.tags.iter()))
            + blobs as Credits * CONFIG.blob_cost
            + if matches!(self.extension, Some(Extension::Poll(_))) {
                CONFIG.poll_cost
            } else {
                0
            }
    }

    pub fn make_hot(&mut self, user_id: UserId, user_balance: Token) {
        // if it's a comment, a reaction is from the users itself or the post is too old, exit
        if self.parent.is_some()
            || self.user == user_id
            || self.timestamp() + CONFIG.max_age_hot_post_days * DAY < time()
        {
            return;
        };

        // negative reactions balance
        let rewards = config::reaction_rewards();
        if self
            .reactions
            .iter()
            .map(|(r_id, users)| {
                rewards.get(r_id).copied().unwrap_or_default() * users.len() as i64
            })
            .sum::<i64>()
            < 0
        {
            return;
        }

        let endorsement1 = (user_balance as f32).sqrt() as u32;
        let endorsement2 = (endorsement1 as f32).sqrt() as u32;

        self.heat += endorsement1 + self.reposts.len() as u32 * endorsement2;
    }

    /// Returns the post the way the viewer gets it. Who took part in a poll is nobody else's
    /// business: next to the open votes, the full list would name everybody who voted anonymously.
    pub fn for_viewer(&self, viewer: Option<UserId>) -> Cow<'_, Post> {
        let mut post = Cow::Borrowed(self);
        if matches!(&self.extension, Some(Extension::Poll(poll)) if !poll.voters.is_empty()) {
            if let Some(Extension::Poll(poll)) = &mut post.to_mut().extension {
                poll.voters.retain(|id| Some(*id) == viewer);
            }
        }
        post
    }

    pub fn heat(&self, now: Time) -> u64 {
        let time_left = (CONFIG.max_age_hot_post_days * DAY)
            // An edit doesn't make an old post hot again.
            .saturating_sub(now.saturating_sub(self.timestamp()))
            / 1000000;
        self.heat as u64 * time_left
    }

    /// Checks if the poll has ended. If not, returns `Ok(false)`. If the poll ended,
    /// returns `Ok(true)` and assings the result weighted by the token voting power.
    pub fn conclude_poll(state: &mut State, post_id: &PostId, now: u64) -> Result<bool, String> {
        let post = Post::get(state, post_id).ok_or("no post found")?;
        let Some(Extension::Poll(poll)) = post.extension.as_ref() else {
            return Err("no poll extension".into());
        };
        if poll.end(post.timestamp()) > now {
            return Ok(false);
        }

        let weighted_by_tokens = poll
            .votes
            .iter()
            .map(|(option, ids)| {
                let votes = ids
                    .iter()
                    .filter_map(|id| state.users.get(id))
                    .map(|user| user.total_balance())
                    .sum();
                (*option, votes)
            })
            .collect();
        Post::mutate(state, post_id, |post| {
            if let Some(Extension::Poll(poll)) = post.extension.as_mut() {
                poll.weighted_by_tokens = weighted_by_tokens;
            }
            Ok(true)
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn edit(
        id: PostId,
        body: String,
        blobs: Vec<(String, Blob)>,
        patch: String,
        picked_realm: Option<String>,
        principal: Principal,
        timestamp: u64,
    ) -> Result<(), String> {
        let blobs = mutate(|state| {
            let user = state.principal_to_user(principal).ok_or("no user found")?;
            let mut post = Post::get(state, &id).ok_or("no post found")?.clone();
            if post.user != user.id {
                return Err("unauthorized".to_string());
            }
            if post.is_deleted() {
                return Err("post deleted".into());
            }
            // Comments always belong to the same realm as the discussion, and proposals to the DAO.
            let picked_realm = if post.parent.is_some()
                || matches!(post.extension, Some(Extension::Proposal(_)))
            {
                post.realm.clone()
            } else {
                realm_id(picked_realm)
            };
            if picked_realm != post.realm {
                if let Some(realm_id) = &picked_realm {
                    if !user.realms.contains(realm_id) || !state.realms.contains_key(realm_id) {
                        return Err("you're not in the realm".into());
                    }
                    check_realm_gate(state, user, realm_id)?;
                }
            }
            let user_id = user.id;

            if patch.len() > CONFIG.max_post_length {
                return Err("invalid edit patch".into());
            }

            if post.patches.len() >= 10 {
                return Err("maximum edit history reached".into());
            }

            // Images that are part of the post already, don't need to be stored again.
            let mut blobs = unique_blobs(blobs);
            blobs.retain(|(id, _)| !post.has_blob(id));
            if !blobs.is_empty() {
                state.accepts_new_calls()?;
            }

            let old_images = external_images(&post.body);
            post.tags = tags(CONFIG.max_tag_length, &body);
            post.body.clone_from(&body);
            post.valid(&blobs)?;
            let added_images = paid_images(external_images(&body).difference(&old_images));
            let costs = post.costs(state, blobs.len()) + added_images * CONFIG.external_image_cost;
            state.charge_in_realm(
                user_id,
                costs,
                post.realm.as_ref(),
                format!("editing of post [{0}](#/post/{0})", id),
            )?;
            state.settle_upload(principal, content_size(&body, &blobs) + patch.len());
            post.patches.push((post.timestamp, patch));
            post.timestamp = timestamp;
            // A hashtag can come with an edit.
            if !post.tags.is_empty() {
                state.list_post_with_tags(id);
            }

            let current_realm = post.realm.clone();

            // After we validated the new edited copy of the post, charged the user, we should remove the
            // old post, and insert the edited one.
            Post::take(state, &id).expect("couldn't remove old post");
            Post::save(state, post);

            if current_realm != picked_realm {
                change_realm(state, id, picked_realm)
            }
            Ok(blobs)
        })?;

        if !blobs.is_empty() {
            let _call = canisters::open_call(&format!("blobs_storing_for_{}", id))?;
            Post::save_blobs(id, blobs).await?;
        }

        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create(
        state: &mut State,
        body: String,
        blobs: &[(String, Blob)],
        principal: Principal,
        timestamp: u64,
        parent: Option<PostId>,
        picked_realm: Option<String>,
        extension: Option<Extension>,
    ) -> Result<PostId, String> {
        let user = match state.principal_to_user(principal) {
            Some(user) => user,
            None => return Err("no user found".into()),
        };

        let realm = match parent {
            Some(id) => Post::get(state, &id)
                .ok_or("the post you're replying to doesn't exist")?
                .realm
                .clone(),
            None => realm_id(picked_realm),
        };
        if let Some(realm_id) = &realm {
            if parent.is_none() && !user.realms.contains(realm_id) {
                return Err(format!("not a member of the realm {}", realm_id));
            }
            check_realm_gate(state, user, realm_id)?;
        }

        // Check if the direct parent comment's author has blocked the commenter
        if let Some(parent_id) = parent {
            if let Some(parent_post) = Post::get(state, &parent_id) {
                if let Some(parent_author) = state.users.get(&parent_post.user) {
                    if parent_author.blacklist.contains(&user.id) {
                        return Err("you cannot reply to users who blocked you".into());
                    }
                }
            }
        }

        if let Some(discussion_owner) = parent.and_then(|post_id| {
            state.thread(post_id).next().and_then(|post_id| {
                Post::get(state, &post_id).and_then(|post| state.users.get(&post.user))
            })
        }) {
            if !discussion_owner.accepts(user.id, &user.get_filter()) {
                return Err(format!(
                    "you cannot participate in discussions started by {}",
                    discussion_owner.name
                ));
            }
        }

        let user_id = user.id;
        let controversial = user.controversial();
        let user_balance = user.balance;
        let mut post = Post::new(
            user_id,
            tags(CONFIG.max_tag_length, &body),
            body,
            timestamp,
            parent,
            extension,
            realm.clone(),
            (user_balance / token::base()).min(CONFIG.post_heat_token_balance_cap) as u32,
        );
        let costs = post.costs(state, blobs.len())
            + paid_images(external_images(&post.body).iter()) * CONFIG.external_image_cost;
        post.valid(blobs)?;
        // Check this before charging or indexing anything: errors don't roll back the state.
        match post.extension.as_ref() {
            Some(Extension::Poll(poll)) => poll.validate()?,
            Some(Extension::Repost(post_id)) if Post::get(state, post_id).is_none() => {
                return Err("reposted post not found".into());
            }
            _ => {}
        }
        let future_id = state.next_post_id;
        let is_comment = parent.is_some();
        let excess_factor = user
            .posts(state, 0, is_comment)
            .take_while(|post| post.timestamp() + if is_comment { HOUR } else { DAY } > timestamp)
            .count()
            .saturating_sub(if is_comment {
                CONFIG.max_comments_per_hour
            } else {
                CONFIG.max_posts_per_day
            });

        let excess_penalty =
            CONFIG.excess_penalty * excess_factor as Credits * (1 + blobs.len() as Credits);
        if user.credits() < costs + excess_penalty {
            return Err("not enough credits".into());
        }
        if excess_penalty > 0 {
            state.charge_in_realm(
                user_id,
                excess_penalty,
                realm.as_ref(),
                "excessive posting penalty",
            )?;
        }
        state.charge_in_realm(
            user_id,
            costs,
            realm.as_ref(),
            format!(
                "new {0} [{1}](#/post/{1})",
                if parent.is_some() { "comment" } else { "post" },
                future_id
            ),
        )?;
        let user = state.users.get_mut(&user_id).expect("no user found");
        user.posts.push(future_id);
        // reorder realms
        if let Some(name) = &realm {
            if user.realms.contains(name) {
                user.realms.retain(|id| id != name);
                user.realms.push(name.clone());
            }
        }
        user.last_activity = timestamp;
        let id = state.new_post_id();
        post.id = id;
        if let Some(realm) = realm.and_then(|name| state.realms.get_mut(&name)) {
            if parent.is_none() {
                realm.posts.push(post.id);
                realm.num_posts += 1;
            }
            realm.last_update = timestamp;
        }
        if !post.tags.is_empty() {
            state.list_post_with_tags(post.id)
        }
        if let Some(parent_id) = post.parent {
            let result = Post::mutate(state, &parent_id, |parent_post| {
                parent_post.children.push(id);
                parent_post.watchers.insert(user_id);
                if parent_post.user != user_id {
                    return Ok(Some((parent_post.user, parent_post.id)));
                }
                Ok(None)
            })?;
            // Reward user for spawning activity with their post.
            if let Some((parent_post_author, parent_post_id)) = result {
                state.spend_to_user_rewards(
                    parent_post_author,
                    CONFIG.response_reward,
                    format!("response to post [{0}](#/post/{0})", parent_post_id),
                )
            }
        }
        match post.extension.as_ref() {
            Some(Extension::Poll(_)) => {
                state.pending_polls.insert(post.id);
            }
            Some(Extension::Repost(post_id)) => {
                Post::mutate(state, post_id, |post| {
                    post.reposts.push(id);
                    Ok(())
                })?;
            }
            _ => (),
        };

        notify_about(state, &post);

        if post.parent.is_none() {
            state.root_posts += 1
        }

        Post::save(state, post);

        state
            .thread(id)
            .filter(|post_id| post_id != &id)
            .try_for_each(|id| {
                Post::mutate(state, &id, |post| {
                    post.tree_size += 1;
                    post.tree_update = timestamp;
                    if !controversial {
                        post.make_hot(user_id, user_balance);
                    }
                    Ok(())
                })
            })
            .expect("couldn't adjust post on the thread");

        Ok(id)
    }

    pub fn count(state: &State) -> usize {
        state.posts.len() + state.memory.posts.len()
    }

    // Get the post from the heap if available, or load from the stable memory into the cache and
    // return the reference to it
    pub fn get<'a>(state: &'a State, post_id: &PostId) -> Option<&'a Post> {
        state.posts.get(post_id).or_else(|| {
            let boxed = cache().get(post_id).or_else(|| {
                state.memory.posts.get(post_id).and_then(|mut post: Post| {
                    let cache = cache();
                    post.archived = true;
                    cache.insert(*post_id, Box::new(post));
                    cache.get(post_id)
                })
            });
            boxed.map(|ptr| &**ptr)
        })
    }

    // Takes the post from cold or hot memory
    fn take(state: &mut State, post_id: &PostId) -> Result<Post, String> {
        cache().remove(post_id);
        state
            .posts
            .remove(post_id)
            .ok_or("no post found".to_string())
            .or_else(|_| state.memory.posts.remove(post_id))
            .map_err(|err| format!("couldn't take post {}: {}", post_id, err))
    }

    // Takes the post from hot or cold memory, mutates and inserts into the hot memory
    pub fn mutate<T, F>(state: &mut State, post_id: &PostId, f: F) -> Result<T, String>
    where
        F: FnOnce(&mut Post) -> Result<T, String>,
    {
        let mut post = Post::take(state, post_id)?;
        let result = f(&mut post);
        Post::save(state, post);
        result
    }

    /// Works like `mutate`, but archived posts stay in the cold memory. Has to be used for all changes
    /// that are free for users, so that nobody can bring the whole archive back to the hot memory.
    pub fn mutate_in_place<T, F>(state: &mut State, post_id: &PostId, f: F) -> Result<T, String>
    where
        F: FnOnce(&mut Post) -> Result<T, String>,
    {
        let archived = !state.posts.contains_key(post_id);
        let mut post = Post::take(state, post_id)?;
        let result = f(&mut post);
        // We'd damage the backup if we wrote to the stable memory now.
        if archived && !state.backup_exists {
            state
                .memory
                .posts
                .insert(*post_id, post)
                .expect("couldn't archive post");
        } else {
            Post::save(state, post);
        }
        result
    }

    fn save(state: &mut State, post: Post) {
        if state.posts.insert(post.id, post).is_some() {
            panic!("no post should exist")
        }
    }
}

/// Returns the number of bytes the user sent us for this content.
pub fn content_size(body: &str, blobs: &[(String, Blob)]) -> usize {
    body.len() + blobs.iter().map(|(_, blob)| blob.len()).sum::<usize>()
}

/// The id becomes a part of a URL.
pub fn valid_blob(id: &str, blob: &Blob) -> bool {
    !id.is_empty()
        && id.len() <= 8
        && id.chars().all(|c| c.is_ascii_alphanumeric())
        && !blob.is_empty()
        && blob.len() <= CONFIG.max_blob_size_bytes
}

// Moves a configured number of posts from hot to cold memory.
pub fn archive_cold_posts(state: &mut State, max_posts_in_heap: usize) -> Result<(), String> {
    let mut posts: Vec<&Post> = state.posts.values().collect();
    let posts_to_archive = posts
        .len()
        .saturating_sub(max_posts_in_heap)
        // We cap the number at `max_posts_in_heap` because we know for sure this archiving will
        // never run out of instructions.
        .min(max_posts_in_heap);
    if posts_to_archive == 0 {
        return Ok(());
    }

    // sort from newest to oldest
    posts.sort_unstable_by_key(|p| std::cmp::Reverse(p.timestamp().max(p.tree_update)));
    let ids = posts
        .into_iter()
        .skip(max_posts_in_heap)
        .rev()
        .take(posts_to_archive)
        .map(|post| post.id)
        .collect::<Vec<_>>();
    let archived_posts = ids.len();

    ids.into_iter()
        .try_for_each(|post_id| {
            let post = state
                .posts
                .remove(&post_id)
                .ok_or(format!("no post found for id={post_id}"))?;
            state.memory.posts.insert(post_id, post)
        })
        .expect("couldn't archive post");

    state.backup_exists = false;

    state.logger.archiving(format!(
        "`{}` posts archived (posts still in heap: `{}`, instructions used: `{}B`)",
        archived_posts,
        state.posts.len(),
        performance_counter(0) / 1000000000
    ));
    Ok(())
}

// The name of the app stands for no realm.
fn realm_id(picked_realm: Option<RealmId>) -> Option<RealmId> {
    picked_realm.filter(|name| name.to_lowercase() != CONFIG.name.to_lowercase())
}

// Checks if the realm lets the user add posts to it.
fn check_realm_gate(state: &State, user: &User, realm_id: &RealmId) -> Result<(), String> {
    let Some(realm) = state.realms.get(realm_id) else {
        return Ok(());
    };
    let whitelist = &realm.whitelist;
    if !whitelist.is_empty() && !whitelist.contains(&user.id)
        || whitelist.is_empty() && !user.get_filter().passes(&realm.filter)
    {
        return Err(format!(
            "{} realm is gated and you are not allowed to post to this realm",
            realm_id
        ));
    }
    Ok(())
}

pub fn change_realm(state: &mut State, root_post_id: PostId, new_realm: Option<String>) {
    let mut post_ids = vec![root_post_id];

    while let Some(post_id) = post_ids.pop() {
        let Some((children, realm)) =
            Post::get(state, &post_id).map(|post| (post.children.clone(), post.realm.clone()))
        else {
            continue;
        };
        post_ids.extend_from_slice(&children);
        let root = Post::mutate(state, &post_id, |post| {
            post.realm.clone_from(&new_realm);
            Ok(post.parent.is_none())
        })
        .expect("couldn't mutate post");

        if let Some(id) = realm {
            let realm = state.realms.get_mut(&id).expect("no realm found");
            let prev_len = realm.posts.len();
            realm.posts.retain(|id| id != &root_post_id);
            if realm.posts.len() < prev_len {
                realm.num_posts = realm.num_posts.saturating_sub(1);
            }
            realm.last_update = time();
        }
        if let Some(id) = &new_realm {
            let realm = state.realms.get_mut(id).expect("no realm found");
            if root {
                realm.posts.push(root_post_id);
                realm.num_posts += 1;
            }
            realm.last_update = time();
        }
    }
}

fn notify_about(state: &mut State, post: &Post) {
    let post_user = state.users.get(&post.user).expect("no user found");
    let user_filter = post_user.get_filter();
    let author = post_user.name.clone();
    // The line of the post that goes to devices. It is made once, whoever it goes to.
    let line = std::cell::OnceCell::new();
    let preview = || {
        line.get_or_init(|| {
            push::preview(
                &post.body,
                matches!(post.extension, Some(Extension::Poll(_))),
            )
        })
        .clone()
    };
    // Nothing is prepared where no canister hands it on. Proposals come from other methods, which
    // hand nothing over to devices.
    let to_devices =
        push::sender().is_some() && !matches!(post.extension, Some(Extension::Proposal(_)));

    let mut notified: HashSet<_> = HashSet::new();
    // Don't notify the author
    notified.insert(post.user);
    if let Some(parent) = post
        .parent
        .and_then(|parent_id| Post::get(state, &parent_id))
    {
        let parent_author = parent.user;
        if parent_author != post.user {
            if let Some(user) = state.users.get_mut(&parent_author) {
                if user.accepts(post.user, &user_filter) {
                    user.notify_about_post("A new reply to your post", post.id);
                    if to_devices {
                        push::collect(
                            user.principal,
                            "reply",
                            &author,
                            preview(),
                            format!("/#/thread/{}", post.id),
                            format!("reply-{}", post.id),
                        );
                    }
                    notified.insert(user.id);
                }
            }
        }
    }

    if let Some(Extension::Repost(post_id)) = post.extension.as_ref() {
        let Some(user_id) = state
            .posts
            .get(post_id)
            .and_then(|post| state.users.get(&post.user).map(|user| user.id))
        else {
            return;
        };
        if notified.contains(&user_id) {
            return;
        }
        if let Some(user) = state.users.get_mut(&user_id) {
            if user.accepts(post.user, &user_filter) {
                user.notify_about_post("A new repost of your post", post.id);
            }
            notified.insert(user.id);
        }
    }

    user_handles(CONFIG.max_tag_length, &post.body)
        .into_iter()
        .filter_map(|handle| state.user(&handle).map(|user| user.id))
        .filter(|id| !notified.contains(id))
        .collect::<Vec<_>>()
        .into_iter()
        .for_each(|mentioned_user_id| {
            let user = state
                .users
                .get_mut(&mentioned_user_id)
                .expect("no user found");
            if user.accepts(post.user, &user_filter) {
                user.notify_about_post("You were mentioned in a post", post.id);
                if to_devices {
                    // A comment is shown in its thread.
                    let page = if post.parent.is_some() {
                        "thread"
                    } else {
                        "post"
                    };
                    push::collect(
                        user.principal,
                        "mention",
                        &author,
                        preview(),
                        format!("/#/{}/{}", page, post.id),
                        format!("mention-{}", post.id),
                    );
                }
                notified.insert(user.id);
            }
        });

    if let Some(parent_id) = post.parent {
        state
            .thread(parent_id)
            .filter_map(|id| Post::get(state, &id))
            .flat_map(|post| {
                post.watchers
                    .clone()
                    .into_iter()
                    .map(move |user_id| (post.id, user_id))
            })
            .collect::<Vec<_>>()
            .into_iter()
            .for_each(|(post_id, user_id)| {
                if notified.contains(&user_id) {
                    return;
                }
                if let Some(user) = state.users.get_mut(&user_id) {
                    if user.accepts(post.user, &user_filter) {
                        user.notify_about_watched_post(
                            post_id,
                            post.id,
                            post.parent.expect("no parent found"),
                        );
                    }
                    notified.insert(user_id);
                }
            });
    }
}

// Extracts hashtags from a string.
fn tags(max_tag_length: usize, input: &str) -> BTreeSet<String> {
    tokens(max_tag_length, input, &['#', '$'])
}

// Extracts user names from a string.
fn user_handles(max_tag_length: usize, input: &str) -> BTreeSet<String> {
    tokens(max_tag_length, input, &['@'])
}

fn tokens(max_tag_length: usize, input: &str, tokens: &[char]) -> BTreeSet<String> {
    use std::iter::FromIterator;
    let mut tags = Vec::new();
    let mut tag = Vec::new();
    let mut token_found = false;
    let mut whitespace_seen = true;
    for c in input.chars() {
        match c {
            t if whitespace_seen && tokens.contains(&t) => {
                token_found = true;
            }
            c if token_found => {
                if c.is_alphanumeric() || ['-', '_'].iter().any(|v| v == &c) {
                    tag.push(c);
                } else {
                    if !tag.iter().all(|c| c.is_numeric()) {
                        tags.push(String::from_iter(tag.clone()));
                    }
                    tag.clear();
                    token_found = false;
                }
            }
            _ => {}
        }
        whitespace_seen = c == ' ' || c == '\n' || c == '\t';
    }
    tags.push(String::from_iter(tag));
    tags.into_iter()
        .filter(|tag| {
            let l = tag.chars().count();
            l > 0 && l <= max_tag_length
        })
        .collect::<BTreeSet<_>>()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        env::tests::{create_user, pr},
        STATE,
    };

    #[test]
    fn test_new_poll_has_no_votes() {
        STATE.with(|cell| cell.replace(Default::default()));
        mutate(|state| {
            create_user(state, pr(0));
            let poll = Poll {
                options: vec!["A".into(), "B".into()],
                deadline: 24,
                votes: BTreeMap::from([(0, BTreeSet::from([5]))]),
                voters: BTreeSet::from([5, 6]),
                weighted_by_karma: BTreeMap::from([(0, 1000)]),
                weighted_by_tokens: BTreeMap::from([(1, 1000)]),
            };
            let id = Post::create(
                state,
                "poll".into(),
                &[],
                pr(0),
                0,
                None,
                None,
                Some(Extension::Poll(poll)),
            )
            .unwrap();
            let Some(Extension::Poll(poll)) = &Post::get(state, &id).unwrap().extension else {
                panic!("no poll");
            };
            assert_eq!(poll.options.len(), 2);
            assert!(poll.votes.is_empty());
            assert!(poll.voters.is_empty());
            assert!(poll.weighted_by_karma.is_empty());
            assert!(poll.weighted_by_tokens.is_empty());
        });
    }

    fn poll(options: Vec<String>, deadline: u64) -> Option<Extension> {
        Some(Extension::Poll(Poll {
            options,
            deadline,
            ..Default::default()
        }))
    }

    #[test]
    fn test_poll_rules() {
        STATE.with(|cell| cell.replace(Default::default()));
        mutate(|state| {
            create_user(state, pr(0));
            let mut create = |options: &[&str], deadline| {
                let options = options.iter().map(|option| option.to_string()).collect();
                let extension = poll(options, deadline);
                Post::create(state, "x".into(), &[], pr(0), 0, None, None, extension)
            };
            let many = (0..21).map(|n| n.to_string()).collect::<Vec<_>>();
            let many = many
                .iter()
                .map(|option| option.as_str())
                .collect::<Vec<_>>();

            assert_eq!(create(&["A", "B"], 24), Ok(0));
            assert_eq!(create(&many[..20], 7 * 24), Ok(1));
            for options in [&many, &vec![], &vec!["A"]] {
                assert_eq!(
                    create(options, 24),
                    Err("a poll needs between 2 and 20 options".into())
                );
            }
            assert_eq!(
                create(&["A", " "], 24),
                Err("poll options can't be empty".into())
            );
            for deadline in [0, 23, 7 * 24 + 1, u64::MAX] {
                assert_eq!(
                    create(&["A", "B"], deadline),
                    Err("a poll has to be open between 1 and 7 days".into())
                );
            }
        });
    }

    #[test]
    fn test_stored_polls_with_invalid_deadlines() {
        STATE.with(|cell| cell.replace(Default::default()));
        mutate(|state| {
            create_user(state, pr(0));
            create_user(state, pr(1));
            let options = vec!["A".to_string(), "B".to_string()];
            let id = Post::create(
                state,
                "poll".into(),
                &[],
                pr(0),
                0,
                None,
                None,
                poll(options.clone(), 24),
            )
            .unwrap();
            Post::mutate(state, &id, |post| {
                post.timestamp = 10 * WEEK;
                post.extension = poll(options, u64::MAX);
                Ok(())
            })
            .unwrap();

            let now = 11 * WEEK;
            assert_eq!(state.vote_on_poll(pr(1), now, id, 0, false), Ok(()));
            assert_eq!(state.vote_on_poll(pr(1), now, id, 1, false), Ok(()));
            assert_eq!(Post::conclude_poll(state, &id, now), Ok(false));
        });
    }

    #[test]
    fn test_free_changes_keep_posts_archived() {
        STATE.with(|cell| cell.replace(Default::default()));
        mutate(|state| {
            state.memory.init_test_api();
            create_user(state, pr(0));
            let voter = create_user(state, pr(1));
            for i in 0..4 {
                let options = vec!["A".into(), "B".into()];
                let body = format!("test {}", i);
                Post::create(state, body, &[], pr(0), i, None, None, poll(options, 24)).unwrap();
            }
            archive_cold_posts(state, 2).unwrap();
            let archived = |state: &State| (state.posts.len(), state.memory.posts.len());
            assert_eq!(archived(state), (2, 2));

            assert_eq!(state.vote_on_poll(pr(1), 0, 0, 1, false), Ok(()));
            assert_eq!(
                state.vote_on_poll(pr(1), 0, 0, 7, false),
                Err("invalid vote".into())
            );
            let following =
                Post::mutate_in_place(state, &0, |post| Ok(post.toggle_following(voter)));
            assert_eq!(following, Ok(true));
            assert_eq!(Post::conclude_poll(state, &0, 0), Ok(false));
            assert_eq!(archived(state), (2, 2));

            let post = Post::get(state, &0).unwrap();
            assert!(post.archived);
            assert_eq!(post.body, "test 0");
            assert!(post.watchers.contains(&voter));
            let Some(Extension::Poll(poll)) = &post.extension else {
                panic!("no poll");
            };
            assert!(poll.votes[&1].contains(&voter));

            // Hot posts stay hot
            Post::mutate_in_place(state, &3, |post| Ok(post.toggle_following(voter))).unwrap();
            assert_eq!(archived(state), (2, 2));
            assert!(Post::get(state, &3).unwrap().watchers.contains(&voter));

            // Writing to the stable memory would damage the backup
            state.backup_exists = true;
            Post::mutate_in_place(state, &0, |post| Ok(post.toggle_following(voter))).unwrap();
            assert_eq!(archived(state), (3, 1));
            assert!(!Post::get(state, &0).unwrap().watchers.contains(&voter));

            assert!(Post::mutate_in_place(state, &99, |_| Ok(())).is_err());
            assert!(state.vote_on_poll(pr(1), 0, 99, 1, false).is_err());
        });
    }

    async fn edit(
        id: PostId,
        body: &str,
        blobs: Vec<(String, Blob)>,
        realm: Option<&str>,
    ) -> Result<(), String> {
        Post::edit(
            id,
            body.into(),
            blobs,
            "patch".into(),
            realm.map(|id| id.into()),
            pr(0),
            0,
        )
        .await
    }

    #[test]
    fn test_anonymous_votes() {
        STATE.with(|cell| cell.replace(Default::default()));
        mutate(|state| {
            let users = (0..8)
                .map(|i| create_user(state, pr(i)))
                .collect::<Vec<_>>();
            let options = vec!["A".into(), "B".into()];
            let id = Post::create(
                state,
                "poll".into(),
                &[],
                pr(0),
                0,
                None,
                None,
                poll(options, 72),
            )
            .unwrap();
            fn stored(state: &State, id: PostId) -> Poll {
                match &Post::get(state, &id).unwrap().extension {
                    Some(Extension::Poll(poll)) => poll.clone(),
                    _ => panic!("no poll"),
                }
            }
            // Older polls have this number for all anonymous votes of an option.
            Post::mutate(state, &id, |post| {
                if let Some(Extension::Poll(poll)) = post.extension.as_mut() {
                    poll.votes.insert(1, BTreeSet::from([UserId::MAX]));
                }
                Ok(())
            })
            .unwrap();

            // Each vote counts, and the numbers don't tell who was first.
            for (i, vote) in [(1, 0), (2, 0), (3, 1), (4, 0)] {
                state.vote_on_poll(pr(i), 0, id, vote, true).unwrap();
                assert!(state.vote_on_poll(pr(i), 0, id, vote, true).is_err());
            }
            // An open vote can still become an anonymous one.
            state.vote_on_poll(pr(5), 0, id, 0, false).unwrap();
            state.vote_on_poll(pr(5), 0, id, 1, true).unwrap();
            state.vote_on_poll(pr(6), 0, id, 0, false).unwrap();
            let poll = stored(state, id);
            assert_eq!(
                poll.votes[&0],
                BTreeSet::from([
                    users[6],
                    ANONYMOUS_VOTE - 2,
                    ANONYMOUS_VOTE - 1,
                    ANONYMOUS_VOTE
                ])
            );
            assert_eq!(
                poll.votes[&1],
                BTreeSet::from([ANONYMOUS_VOTE - 1, ANONYMOUS_VOTE, UserId::MAX])
            );
            assert_eq!(poll.voters.len(), 6);

            // The list of voters stays with us.
            let voters = |viewer| {
                let post = Post::get(state, &id).unwrap().for_viewer(viewer);
                let json = serde_json::json!(post);
                json["extension"]["Poll"]["voters"].clone()
            };
            assert_eq!(voters(None), serde_json::json!([]));
            assert_eq!(voters(Some(users[2])), serde_json::json!([users[2]]));
            assert_eq!(voters(Some(users[7])), serde_json::json!([]));
            assert_eq!(stored(state, id).voters.len(), 6);

            // Nothing else is different in a reply.
            let post = Post::get(state, &id).unwrap();
            let (mut stored, mut sent) = (
                serde_json::json!(post),
                serde_json::json!(post.for_viewer(None)),
            );
            for json in [&mut stored, &mut sent] {
                json["extension"]["Poll"]["voters"].take();
            }
            assert_eq!(stored, sent);
        });
    }

    #[actix_rt::test]
    async fn test_hashtags_of_edited_posts() {
        STATE.with(|cell| cell.replace(Default::default()));
        let fan = mutate(|state| {
            state.memory.init_test_api();
            create_user(state, pr(0));
            let fan = create_user(state, pr(1));
            for body in ["plain", "#coffee", "plain", "#Coffee", "plain"] {
                Post::create(state, body.into(), &[], pr(0), 0, None, None, None).unwrap();
            }
            archive_cold_posts(state, 2).unwrap();
            fan
        });
        let feed = || {
            read(|state| {
                state
                    .posts_by_tags(None, vec!["coffee".into()], vec![], 0)
                    .map(|post| post.id)
                    .collect::<Vec<_>>()
            })
        };
        assert_eq!(feed(), [3, 1]);
        // They are found at their own place, nothing moves up.
        for id in [0, 2, 0] {
            edit(id, "now #COFFEE", vec![], None).await.unwrap();
        }
        assert_eq!(feed(), [3, 2, 1, 0]);
        edit(1, "plain", vec![], None).await.unwrap();
        assert_eq!(feed(), [3, 2, 0]);
        // An edit that nobody paid for changes nothing.
        mutate(|state| {
            let user = state.principal_to_user_mut(pr(0)).unwrap();
            let credits = user.credits();
            user.change_credits(credits, CreditsDelta::Minus, "")
                .unwrap();
        });
        assert!(edit(4, "now #coffee", vec![], None).await.is_err());
        assert_eq!(feed(), [3, 2, 0]);
        read(|state| assert_eq!(state.posts_with_tags, [0, 1, 2, 3]));

        // An edit doesn't make a post hot again.
        mutate(|state| {
            Post::mutate(state, &0, |post| {
                post.make_hot(fan, 10_000);
                // The last edit was a week after the post.
                post.timestamp = WEEK;
                assert_eq!(post.timestamp(), 0);
                assert!(post.heat(DAY) > 0);
                assert_eq!(post.heat(WEEK + HOUR), 0);
                Ok(())
            })
            .unwrap();
        });
    }

    #[actix_rt::test]
    async fn test_editing() {
        STATE.with(|cell| cell.replace(Default::default()));
        let image = |id: &str| (id.to_string(), ByteBuf::from(vec![1; 10]));
        let (user_id, post_id) = mutate(|state| {
            let user_id = create_user(state, pr(0));
            let body = "![](https://example.com/1.png)".to_string();
            let id = Post::create(state, body, &[], pr(0), 0, None, None, None).unwrap();
            // Saved images have keys containing the bucket id
            Post::mutate(state, &id, |post| {
                post.files.insert("abc@aaaaa-aa".into(), (0, 10));
                Ok(())
            })
            .unwrap();
            (user_id, id)
        });
        let credits = || read(|state| state.users[&user_id].credits());

        // Already stored images are neither charged nor stored again. Otherwise, this test would
        // fail, because it would call another canister.
        let before = credits();
        edit(
            post_id,
            "![](/blob/abc)",
            vec![image("abc"), image("abc")],
            None,
        )
        .await
        .unwrap();
        assert_eq!(credits(), before - CONFIG.post_cost);

        // External images are charged if they are new
        let body = "![](https://example.com/2.png) ![](https://media.tenor.com/3.gif)";
        let before = credits();
        edit(post_id, body, vec![], None).await.unwrap();
        assert_eq!(
            credits(),
            before - CONFIG.post_cost - CONFIG.external_image_cost
        );
        let before = credits();
        edit(post_id, &format!("{} test", body), vec![], None)
            .await
            .unwrap();
        assert_eq!(credits(), before - CONFIG.post_cost);

        assert_eq!(
            edit(post_id, "test", vec![image("a/b")], None).await,
            Err("invalid blobs".into())
        );

        mutate(|state| {
            let versions = vec!["a".into(); 4];
            state.delete_post(pr(0), post_id, versions).unwrap();
        });
        let before = credits();
        assert_eq!(
            edit(post_id, "I'm back", vec![], None).await,
            Err("post deleted".into())
        );
        assert_eq!(credits(), before);
        read(|state| assert_eq!(Post::get(state, &post_id).unwrap().body, ""));
    }

    #[actix_rt::test]
    async fn test_moving_posts_into_gated_realms() {
        STATE.with(|cell| cell.replace(Default::default()));
        let (post_id, comment_id) = mutate(|state| {
            create_user(state, pr(0));
            let owner = create_user(state, pr(1));
            for (name, whitelist) in [("OPEN", vec![]), ("CLOSED", vec![owner])] {
                let realm = Realm {
                    whitelist: whitelist.into_iter().collect(),
                    ..Default::default()
                };
                state.realms.insert(name.into(), realm);
            }
            let post_id =
                Post::create(state, "post".into(), &[], pr(1), 0, None, None, None).unwrap();
            let comment_id = Post::create(
                state,
                "comment".into(),
                &[],
                pr(0),
                0,
                Some(post_id),
                None,
                None,
            )
            .unwrap();
            let post_id =
                Post::create(state, "post".into(), &[], pr(0), 0, None, None, None).unwrap();
            assert!(state.toggle_realm_membership(pr(0), "OPEN".into()));
            (post_id, comment_id)
        });
        let realm = |id| read(|state| Post::get(state, &id).unwrap().realm.clone());

        // Not a member
        assert_eq!(
            edit(post_id, "test", vec![], Some("CLOSED")).await,
            Err("you're not in the realm".into())
        );
        // A member, but not on the whitelist
        mutate(|state| {
            let user = state.principal_to_user_mut(pr(0)).unwrap();
            user.realms.push("CLOSED".into());
            user.realms.push("MISSING".into());
        });
        assert_eq!(
            edit(post_id, "test", vec![], Some("CLOSED")).await,
            Err("CLOSED realm is gated and you are not allowed to post to this realm".into())
        );
        assert_eq!(
            edit(post_id, "test", vec![], Some("MISSING")).await,
            Err("you're not in the realm".into())
        );
        assert_eq!(realm(post_id), None);

        edit(post_id, "test", vec![], Some("OPEN")).await.unwrap();
        assert_eq!(realm(post_id), Some("OPEN".into()));

        // The realm can become gated later, but changes of existing posts are still possible
        mutate(|state| state.realms.get_mut("OPEN").unwrap().whitelist = [1].into());
        edit(post_id, "test 2", vec![], Some("OPEN")).await.unwrap();
        edit(post_id, "test 3", vec![], None).await.unwrap();
        assert_eq!(realm(post_id), None);

        // Comments stay where the discussion is
        edit(comment_id, "test", vec![], Some("OPEN"))
            .await
            .unwrap();
        assert_eq!(realm(comment_id), None);

        // Proposals stay in the DAO realm
        mutate(|state| {
            let dao_realm = Some(CONFIG.dao_realm.to_string());
            Post::mutate(state, &post_id, |post| {
                post.extension = Some(Extension::Proposal(0));
                post.realm.clone_from(&dao_realm);
                Ok(())
            })
            .unwrap();
        });
        edit(post_id, "test 4", vec![], None).await.unwrap();
        assert_eq!(realm(post_id).as_deref(), Some(CONFIG.dao_realm));
    }

    #[test]
    fn test_external_images() {
        let urls = |body| external_images(body).into_iter().collect::<Vec<_>>();

        assert!(urls("").is_empty());
        assert!(urls("[link](https://example.com)").is_empty());
        assert!(urls("![](/blob/abc) ![broken] ![](blob:abc) ![](").is_empty());
        assert!(urls("![](data:image/png;base64,abc) ![](ftp://example.com)").is_empty());

        for body in [
            "![](https://example.com/a.png)",
            "![800x600, 20kb](https://example.com/a.png)",
            "![a](  https://example.com/a.png )",
            "![a](<https://example.com/a.png>)",
            "![a]( <https://example.com/a.png> \"title\")",
            "![a](https://example.com/a.png \"title\")",
            "![a](https://example.com/a.png 'title')",
            "![a](\nhttps://example.com/a.png\n)",
            "![a](https://example.com/a.png",
            "[![a](https://example.com/a.png)](https://example.com)",
            "![[a]](https://example.com/a.png)",
            "![](https://example.com/a.png)![](https://example.com/a.png)",
        ] {
            assert_eq!(urls(body), ["https://example.com/a.png"], "{}", body);
        }
        assert_eq!(
            urls("![](https://example.com/a(1).png)(2)"),
            ["https://example.com/a(1).png"]
        );
        assert_eq!(
            urls("![](HTTPS://example.com/a) ![](/blob/b) ![](http://example.com/c)"),
            ["HTTPS://example.com/a", "http://example.com/c"]
        );

        let costs = |body: &str| paid_images(external_images(body).iter());
        assert_eq!(costs("![](https://tenor.com/a.gif)"), 0);
        assert_eq!(costs("![](https://media.TENOR.com/a.gif)"), 0);
        assert_eq!(costs("![](https://media1.tenor.com)"), 0);
        for url in [
            "https://example.com/tenor.com",
            "https://example.com/?tenor.com",
            "https://example.com?.tenor.com/",
            "https://example.com#.tenor.com/",
            "https://example.com\\.tenor.com/",
            "https://tenor.com@example.com/",
            "https://tenor.com:80@example.com/",
            "https://tenor.com.example.com/",
            "https://nottenor.com/a.gif",
            "https:///example.com/.tenor.com",
        ] {
            assert_eq!(costs(&format!("![]({})", url)), 1, "{}", url);
        }
        assert_eq!(
            costs("![](https://example.com/1) ![](https://example.com/2) ![](https://a.tenor.com)"),
            2
        );
    }

    #[test]
    fn test_unique_blobs() {
        let blob = |id: &str, byte| (id.to_string(), ByteBuf::from(vec![byte; 3]));
        let blobs = unique_blobs(vec![blob("a", 1), blob("b", 2), blob("a", 3)]);
        assert_eq!(blobs, [blob("a", 1), blob("b", 2)]);
        assert_eq!(content_size("яя", &blobs), 10);
    }

    #[test]
    fn test_repost_of_missing_post_changes_nothing() {
        STATE.with(|cell| cell.replace(Default::default()));
        mutate(|state| {
            state.memory.init_test_api();
            let id = create_user(state, pr(0));
            let credits = state.users[&id].credits();
            let next_post_id = state.next_post_id;
            assert_eq!(
                Post::create(
                    state,
                    "repost #tag".into(),
                    &[],
                    pr(0),
                    0,
                    None,
                    None,
                    Some(Extension::Repost(999_999)),
                ),
                Err("reposted post not found".into())
            );
            assert_eq!(state.users[&id].credits(), credits);
            assert!(state.users[&id].posts.is_empty());
            assert!(state.posts_with_tags.is_empty());
            assert_eq!(state.next_post_id, next_post_id);
        });
    }

    #[test]
    fn test_post_archiving() {
        static mut MEM_END: u64 = 16;
        static mut MEMORY: Option<Vec<u8>> = None;
        unsafe {
            let size = 1024 * 512;
            MEMORY = Some(Vec::with_capacity(size));
            for _ in 0..size {
                MEMORY.as_mut().unwrap().push(0);
            }
        };
        let mem_grow = |n| unsafe {
            MEM_END += n;
            Ok(0)
        };
        fn mem_end() -> u64 {
            unsafe { MEM_END }
        }
        let writer = |offset, buf: &[u8]| {
            buf.iter().enumerate().for_each(|(i, byte)| unsafe {
                MEMORY.as_mut().unwrap()[offset as usize + i] = *byte
            });
        };
        let reader = |offset, buf: &mut [u8]| {
            for (i, b) in buf.iter_mut().enumerate() {
                *b = unsafe { MEMORY.as_ref().unwrap()[offset as usize + i] }
            }
        };
        STATE.with(|cell| {
            cell.replace(Default::default());
            cell.borrow_mut().memory.set_test_api(
                Box::new(mem_grow),
                Box::new(mem_end),
                Box::new(writer),
                Box::new(reader),
            );
        });

        mutate(|state| {
            for i in 0..10 {
                create_user(state, pr(i));
                let id = Post::create(
                    state,
                    format!("test {}", i),
                    &[],
                    pr(i),
                    0,
                    None,
                    None,
                    None,
                )
                .unwrap();
                // Make every new post be older than the previous one
                Post::mutate(state, &id, |post| {
                    post.timestamp = 10 << i;
                    Ok(())
                })
                .unwrap();
            }

            assert_eq!(state.posts.len(), 10);
            // Trigger post archiving
            archive_cold_posts(state, 5).unwrap();
            assert_eq!(
                state.memory.health("B"),
                "boundary=894B, mem_size=894B, segments=0".to_string()
            );

            // Make sure we have the right numbers in cold and hot memories
            assert_eq!(state.posts.len(), 5);
            assert_eq!(state.memory.posts.len(), 5);

            // Make sure the first posts are deserialized correctly and are marked as archived
            for i in 0..5 {
                let post = Post::get(state, &i).unwrap();
                assert!(post.archived);
                assert_eq!(post.body, format!("test {}", i));
            }
            for i in 5..10 {
                assert!(!Post::get(state, &i).unwrap().archived);
            }

            // Mutate post 1 by reacting on it
            state.react(pr(0), 1, 10, 0).unwrap();

            // This should unarchive the post
            assert!(!Post::get(state, &1).unwrap().archived);
            assert_eq!(state.posts.len(), 6);
            assert_eq!(state.memory.posts.len(), 4);

            // Create a comment on 3rd post
            Post::create(
                state,
                "comment".to_string(),
                &[],
                pr(4),
                0,
                Some(3),
                None,
                None,
            )
            .unwrap();

            // Make sure the post is unarchived
            assert!(!Post::get(state, &3).unwrap().archived);
            assert_eq!(state.posts.len(), 8);
            assert_eq!(state.memory.posts.len(), 3);
            assert_eq!(
                state.memory.health("B"),
                "boundary=894B, mem_size=894B, segments=2".to_string()
            );

            // Archive posts again
            archive_cold_posts(state, 5).unwrap();
            assert_eq!(state.posts.len(), 5);
            assert_eq!(state.memory.posts.len(), 6);
            // Segments were reduced, becasue the new post 10 fits into a gap left from one of the
            // old posts
            assert_eq!(
                state.memory.health("B"),
                "boundary=1250B, mem_size=1250B, segments=1".to_string()
            );
        });
    }

    #[test]
    fn test_hashtag_extraction() {
        let tags = |body| {
            let c = CONFIG;
            let mut t: Vec<_> = tags(c.max_tag_length, body).into_iter().collect();
            t.sort_unstable();
            t.join(" ")
        };
        assert_eq!(tags("This is a string without hashtags!"), "");
        assert_eq!(tags("This is a #string with hashtags!"), "string");
        assert_eq!(tags("#This is a #string with two hashtags!"), "This string");
        assert_eq!(tags("This string has no tags.#bug"), "");
        assert_eq!(tags("This is $TOKEN symbol"), "TOKEN");
        assert_eq!(
            tags("#This is a #string with $333 hashtags!"),
            "This string"
        );
        assert_eq!(tags("#year2021"), "year2021");
        assert_eq!(tags("#year2021 #year2021 #"), "year2021");
        assert_eq!(tags("#Ta1 #ta2"), "Ta1 ta2");
        assert_eq!(tags("#Tag #tag"), "Tag tag");
        assert_eq!(tags("Ой у #лузі червона #калина"), "калина лузі");
        assert_eq!(tags("This is a #feature-request"), "feature-request");
        assert_eq!(tags("Support #under_score"), "under_score");
    }

    #[test]
    fn test_costs() {
        let mut state = State::default();
        let mut p = Post::default();

        // empty post
        assert_eq!(p.costs(&state, Default::default()), CONFIG.post_cost);

        // tag without subscribers
        p.tags = ["world"].iter().map(|x| x.to_string()).collect();
        assert_eq!(p.costs(&state, 0), CONFIG.post_cost);

        state.tag_subscribers.insert("world".into(), 3);
        // tag with subscribers
        p.tags = ["world"].iter().map(|x| x.to_string()).collect();
        assert_eq!(p.costs(&state, 0), CONFIG.post_cost + 3);

        state.tag_subscribers.insert("hello".into(), 10);

        // two tags
        p.tags = ["hello", "world"].iter().map(|x| x.to_string()).collect();
        assert_eq!(p.costs(&state, 0), CONFIG.post_cost + 3 + 10);

        // two tags and a blob
        p.tags = ["hello", "world"].iter().map(|x| x.to_string()).collect();
        assert_eq!(
            p.costs(&state, 1),
            CONFIG.post_cost + 3 + 10 + CONFIG.blob_cost
        );
    }

    #[test]
    fn test_validity() {
        let mut p = Post::default();
        // empty body
        assert!(p.valid(Default::default()).is_err());

        // too long body
        p.body = String::from_utf8(
            "test"
                .as_bytes()
                .iter()
                .cycle()
                .take(CONFIG.max_post_length + 1)
                .cloned()
                .collect::<Vec<_>>(),
        )
        .unwrap();
        assert!(p.valid(Default::default()).is_err());

        // valid body
        p.body = "Hello world!".to_string();
        assert!(p.valid(Default::default()).is_ok());

        // too long blob id
        assert!(p
            .valid(
                vec![(
                    "abcdefghX".to_string(),
                    ByteBuf::from(
                        [0, 1]
                            .iter()
                            .cycle()
                            .take(CONFIG.max_blob_size_bytes)
                            .cloned()
                            .collect::<Vec<_>>()
                    )
                )]
                .as_slice()
            )
            .is_err());

        // valid blob
        assert!(p
            .valid(
                vec![(
                    "abcdefgh".to_string(),
                    ByteBuf::from(
                        [0, 1]
                            .iter()
                            .cycle()
                            .take(CONFIG.max_blob_size_bytes)
                            .cloned()
                            .collect::<Vec<_>>()
                    )
                )]
                .as_slice()
            )
            .is_ok());

        // empty blob
        assert!(p
            .valid(vec![("abcdefgh".to_string(), Default::default())].as_slice())
            .is_err());
    }
}
