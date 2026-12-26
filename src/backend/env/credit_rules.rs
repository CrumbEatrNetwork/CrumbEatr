//! The rules of the credit system, checked over long random runs of everyday actions.
//!
//! Credits appear only when they were bought. Every other action moves existing credits or uses
//! them up. Each run plays a random mix of member actions and compares the books after every
//! single step. A failing run names its seed and step, so it can be played again.

use super::tests::{create_user_with_credits, insert_balance, pr};
use super::*;
use crate::STATE;
use post::{Extension, Poll, Post};

/// Repeatable pseudo-random numbers.
struct Dice(u64);

impl Dice {
    fn roll(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, limit: u64) -> u64 {
        self.roll() % limit.max(1)
    }

    fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }

    fn pick<T: Copy>(&mut self, items: &[T]) -> Option<T> {
        (!items.is_empty()).then(|| items[self.below(items.len() as u64) as usize])
    }
}

/// All credits that exist: in the accounts, and taken from their owners to wait in invites.
#[derive(Clone, Debug, PartialEq)]
struct Books {
    accounts: BTreeMap<UserId, Credits>,
    invites: BTreeMap<String, (UserId, Credits)>,
}

impl Books {
    fn of(state: &State) -> Self {
        Books {
            accounts: state
                .users
                .values()
                .map(|user| (user.id, user.credits()))
                .collect(),
            invites: state
                .invites
                .iter()
                .filter(|(code, _)| {
                    state
                        .invite_details
                        .get(*code)
                        .map(|details| details.prepaid)
                        .unwrap_or_default()
                })
                .map(|(code, invite)| (code.clone(), *invite))
                .collect(),
        }
    }

    fn total(&self) -> u128 {
        self.accounts.values().map(|c| *c as u128).sum::<u128>()
            + self.invites.values().map(|(_, c)| *c as u128).sum::<u128>()
    }

    fn account(&self, id: UserId) -> Credits {
        self.accounts.get(&id).copied().unwrap_or_default()
    }

    /// The accounts that hold another amount now, or are new.
    fn changed(&self, after: &Books) -> BTreeSet<UserId> {
        after
            .accounts
            .iter()
            .filter(|(id, credits)| self.accounts.get(*id) != Some(*credits))
            .map(|(id, _)| *id)
            .collect()
    }
}

/// What one step did.
struct Step {
    action: &'static str,
    went_through: bool,
    /// Credits that were paid for in this step.
    bought: u128,
    /// The step checked every account itself, so accounts may have gained credits.
    moves_credits: bool,
}

fn step(action: &'static str, went_through: bool) -> Step {
    Step {
        action,
        went_through,
        bought: 0,
        moves_credits: false,
    }
}

struct Run {
    dice: Dice,
    now: Time,
    members: Vec<Principal>,
    strangers: u8,
    posts: Vec<PostId>,
    polls: Vec<PostId>,
    realm_posts: Vec<PostId>,
    reports: Vec<(&'static str, u64)>,
    realms: Vec<String>,
}

const PRICE: u64 = 250_000_000;

/// The same steps the method for sending credits takes.
fn send_credits(
    state: &mut State,
    sender: Principal,
    recipient: UserId,
    amount: Credits,
    now: Time,
) -> Result<(), String> {
    let sender = state.principal_to_user(sender).ok_or("no user found")?;
    sender.check_probation(now, "send credits")?;
    let (sender_id, sender_name) = (sender.id, sender.name.clone());
    let recipient_name = &state.users.get(&recipient).ok_or("no user found")?.name;
    state.credit_transfer(
        sender_id,
        recipient,
        amount,
        CONFIG.credit_transaction_fee,
        Destination::Credits,
        format!(
            "credit transfer from @{} to @{}",
            sender_name, recipient_name
        ),
        Some(format!(
            "You have received `{}` credits from @{}",
            amount, sender_name
        )),
    )
}

impl Run {
    fn start(seed: u64, state: &mut State) -> Self {
        let mut run = Run {
            dice: Dice(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1),
            // Late enough for the first members to be past their first days.
            now: 60 * DAY,
            members: Default::default(),
            strangers: 0,
            posts: Default::default(),
            polls: Default::default(),
            realm_posts: Default::default(),
            reports: Default::default(),
            realms: Default::default(),
        };
        state.e8s_for_one_xdr = PRICE;
        for n in 0..6 {
            let credits = run.dice.below(3000);
            let id = create_user_with_credits(state, pr(n), credits);
            insert_balance(state, pr(n), (1 + run.dice.below(50)) * token::base());
            let user = state.users.get_mut(&id).unwrap();
            user.arbiter = n < 3;
            user.last_activity = run.now;
            run.members.push(pr(n));
        }
        // Invites of older versions: their credits are still in the inviter's account.
        for n in 0..2 {
            let id = state.principal_to_user(pr(n)).unwrap().id;
            state.invites.insert(format!("old{}", n), (id, 150));
        }
        run
    }

    fn member(&mut self) -> Principal {
        self.dice.pick(&self.members).unwrap()
    }

    fn id(&self, state: &State, principal: Principal) -> UserId {
        state.principal_to_user(principal).unwrap().id
    }

    fn stranger(&mut self) -> Principal {
        self.strangers = self.strangers.wrapping_add(1);
        Principal::from_slice(&[
            1,
            self.strangers,
            (self.now / DAY) as u8,
            self.dice.roll() as u8,
        ])
    }

    /// Ordinary amounts and the ones at the edges.
    fn amount(&mut self, balance: Credits) -> Credits {
        match self.dice.below(14) {
            0 => 0,
            1 => 1,
            2 => balance,
            3 => balance.saturating_add(1),
            4 => balance.saturating_sub(1),
            5 => balance.saturating_sub(CONFIG.credit_transaction_fee),
            6 => u64::MAX,
            7 => u64::MAX - 1,
            8 => i64::MAX as u64,
            9 => i64::MAX as u64 + 1,
            10 => CONFIG.min_credits_for_inviting,
            _ => self.dice.below(balance.saturating_mul(2).max(10)),
        }
    }

    fn play(&mut self, state: &mut State) -> Step {
        match self.dice.below(100) {
            0..=17 => self.send(state),
            18..=25 => self.create_invite(state),
            26..=33 => self.join(state),
            34..=38 => self.time_passes(state),
            39..=46 => self.buy(state),
            47..=60 => self.post(state),
            61..=75 => self.react(state),
            76..=80 => self.delete(state),
            81..=84 => self.realm(state),
            85..=86 => self.move_out_of_realm(state),
            87..=91 => self.report(state),
            92..=95 => self.poll_vote(state),
            _ => self.housekeeping(state),
        }
    }

    fn send(&mut self, state: &mut State) -> Step {
        let sender = self.member();
        let recipient = if self.dice.chance(10) {
            sender
        } else {
            self.member()
        };
        let (sender_id, recipient_id) = (self.id(state, sender), self.id(state, recipient));
        let before = Books::of(state);
        let amount = self.amount(before.account(sender_id));
        let result = send_credits(state, sender, recipient_id, amount, self.now);
        let after = Books::of(state);
        match &result {
            Ok(()) => {
                let fee = CONFIG.credit_transaction_fee;
                assert_ne!(sender_id, recipient_id, "credits were sent to oneself");
                assert_eq!(
                    after.account(sender_id),
                    before.account(sender_id) - amount - fee,
                    "the sender gave another amount than {} plus the fee",
                    amount
                );
                assert_eq!(
                    after.account(recipient_id),
                    before.account(recipient_id) + amount,
                    "the recipient got another amount than {}",
                    amount
                );
                assert!(
                    before
                        .changed(&after)
                        .is_subset(&BTreeSet::from([sender_id, recipient_id])),
                    "a transfer of {} touched other accounts",
                    amount
                );
                assert_eq!(before.invites, after.invites);
            }
            Err(err) => assert_eq!(
                before, after,
                "a refused transfer ({}) changed credits",
                err
            ),
        }
        Step {
            moves_credits: true,
            ..step("send credits", result.is_ok())
        }
    }

    fn create_invite(&mut self, state: &mut State) -> Step {
        let inviter = self.member();
        let id = self.id(state, inviter);
        let before = Books::of(state);
        let credits = self.amount(before.account(id));
        let bytes: Vec<u8> = (0..32).map(|_| self.dice.roll() as u8).collect();
        let result = state.add_invite(inviter, credits, &bytes, self.now);
        let after = Books::of(state);
        match &result {
            Ok(()) => {
                assert_eq!(after.account(id), before.account(id) - credits);
                assert_eq!(before.changed(&after), BTreeSet::from([id]));
                assert_eq!(after.invites.len(), before.invites.len() + 1);
                assert_eq!(after.total(), before.total(), "an invite changed the total");
            }
            Err(err) => assert_eq!(before, after, "a refused invite ({}) changed credits", err),
        }
        Step {
            moves_credits: true,
            ..step("create an invite", result.is_ok())
        }
    }

    fn join(&mut self, state: &mut State) -> Step {
        let codes: Vec<String> = state.invites.keys().cloned().collect();
        let code = match self.dice.below(10) {
            0 => "0000000000000000".to_string(),
            _ => match codes.get(self.dice.below(codes.len() as u64) as usize) {
                Some(code) => code.clone(),
                None => return step("join with an invite", false),
            },
        };
        // Mostly a new person, sometimes somebody who has an account already.
        let principal = if self.dice.chance(10) {
            self.member()
        } else {
            self.stranger()
        };
        let known = state.principal_to_user(principal).map(|user| user.id);
        let invite = state.invites.get(&code).copied();
        let before = Books::of(state);
        let prepaid = before.invites.contains_key(&code);
        let name = format!("m{}", state.users.len());
        let result = state.use_invite(principal, name, &code, self.now);
        let after = Books::of(state);
        match &result {
            Ok(()) => {
                assert_eq!(
                    known, None,
                    "an invite was used by somebody with an account"
                );
                let (inviter, credits) = invite.expect("an unknown invite was accepted");
                let id = self.id(state, principal);
                assert_eq!(
                    after.account(id),
                    credits,
                    "the new member got another amount"
                );
                assert!(
                    !state.invites.contains_key(&code),
                    "a used invite is still open"
                );
                if prepaid {
                    assert_eq!(before.changed(&after), BTreeSet::from([id]));
                } else {
                    assert_eq!(after.account(inviter), before.account(inviter) - credits);
                    assert_eq!(before.changed(&after), BTreeSet::from([id, inviter]));
                }
                assert_eq!(after.total(), before.total(), "joining changed the total");
                // The clock of the tests stands still at zero, and nobody can be younger than that.
                state.users.get_mut(&id).unwrap().timestamp = 0;
                self.members.push(principal);
            }
            Err(err) => assert_eq!(
                before, after,
                "a refused invite use ({}) changed credits",
                err
            ),
        }
        Step {
            moves_credits: true,
            ..step("join with an invite", result.is_ok())
        }
    }

    fn time_passes(&mut self, state: &mut State) -> Step {
        self.now += self.dice.below(5 * DAY);
        let before = Books::of(state);
        state.remove_expired_invites(self.now);
        let after = Books::of(state);
        assert_eq!(
            after.total(),
            before.total(),
            "expired invites changed the total"
        );
        for id in before.changed(&after) {
            let returned: Credits = before
                .invites
                .iter()
                .filter(|(code, (owner, _))| *owner == id && !after.invites.contains_key(*code))
                .map(|(_, (_, credits))| *credits)
                .sum();
            assert_eq!(after.account(id), before.account(id) + returned);
        }
        Step {
            moves_credits: true,
            ..step("time passes", before != after)
        }
    }

    fn buy(&mut self, state: &mut State) -> Step {
        let member = self.dice.chance(85);
        let principal = if member {
            self.member()
        } else {
            self.stranger()
        };
        let credits = self
            .dice
            .pick(&[250, 500, 1000, 2000, 3000, 5000, 10000])
            .unwrap();
        // Payments received by older versions don't say how many credits they were for.
        let old = self.dice.chance(15);
        let base_e8s = PRICE * credits / 1000;
        let paid_e8s = if old && self.dice.chance(50) {
            self.dice.below(base_e8s)
        } else {
            base_e8s
        };
        invoices::tests::store_payment(
            &mut state.accounting,
            principal,
            if old { 0 } else { credits },
            base_e8s,
            paid_e8s,
        );

        let before = Books::of(state);
        let result = state.redeem_payment(principal);
        let after = Books::of(state);
        if !member {
            assert_eq!(before, after, "a payment without an account gave credits");
            assert!(state.accounting.unredeemed(&principal).is_some());
            state.accounting.close(&principal);
            return step("payment without an account", result.is_ok());
        }
        result.expect("a payment wasn't converted");
        let id = self.id(state, principal);
        let bought = after.account(id) - before.account(id);
        if old {
            // Never more than the paid ICP are worth.
            assert!(bought as u128 <= paid_e8s as u128 * 1000 / PRICE as u128 + 1);
            assert!(bought <= credits);
        } else {
            assert_eq!(
                bought, credits,
                "another amount than the paid one was added"
            );
        }
        assert!(before.changed(&after).iter().all(|changed| *changed == id));
        assert_eq!(before.invites, after.invites);

        // The same payment counts once.
        assert!(state.accounting.unredeemed(&principal).is_none());
        state.redeem_payment(principal).unwrap();
        assert_eq!(Books::of(state), after, "a payment was converted twice");

        Step {
            bought: bought as u128,
            moves_credits: true,
            ..step("buy credits", true)
        }
    }

    fn post(&mut self, state: &mut State) -> Step {
        let author = self.member();
        let parent = self.dice.pick(&self.posts).filter(|_| self.dice.chance(40));
        let realm = match self.dice.below(4) {
            0 => self.dice.below(self.realms.len() as u64) as usize,
            _ => usize::MAX,
        };
        let realm = self.realms.get(realm).cloned();
        let extension = match self.dice.below(10) {
            0 => Some(Extension::Poll(Poll {
                options: vec!["a".into(), "b".into(), "c".into()],
                deadline: 24 + self.dice.below(72),
                ..Default::default()
            })),
            1 => self.dice.pick(&self.posts).map(Extension::Repost),
            _ => None,
        };
        let poll = matches!(extension, Some(Extension::Poll(_)));
        let in_realm = realm.is_some() && parent.is_none();
        let body = format!("notes {} #day{}", self.dice.below(1000), self.now / DAY);
        let result = Post::create(state, body, &[], author, self.now, parent, realm, extension);
        if let Ok(id) = result {
            self.posts.push(id);
            if poll {
                self.polls.push(id);
            }
            if in_realm {
                self.realm_posts.push(id);
            }
        }
        step("post", result.is_ok())
    }

    fn react(&mut self, state: &mut State) -> Step {
        let Some(post_id) = self.dice.pick(&self.posts) else {
            return step("react", false);
        };
        let member = self.member();
        let mut reactions: Vec<u16> = CONFIG.reactions.iter().map(|(id, _)| *id).collect();
        reactions.push(7);
        let reaction = self.dice.pick(&reactions).unwrap();
        let result = state.react(member, post_id, reaction, self.now);
        step("react", result.is_ok())
    }

    fn delete(&mut self, state: &mut State) -> Step {
        let Some(post_id) = self.dice.pick(&self.posts) else {
            return step("delete a post", false);
        };
        let Some(post) = Post::get(state, &post_id).cloned() else {
            return step("delete a post", false);
        };
        // Mostly the author, sometimes somebody else.
        let member = match state.users.get(&post.user) {
            Some(user) if self.dice.chance(80) => user.principal,
            _ => self.member(),
        };
        let before = Books::of(state);
        let result = state.delete_post(member, post_id, vec![post.body.clone()]);
        let after = Books::of(state);
        match &result {
            Ok(()) => {
                assert_eq!(
                    self.id(state, member),
                    post.user,
                    "deleted by somebody else"
                );
                // The author gives back what the post earned from reactions and pays for the
                // deletion. Nobody else gains or loses anything.
                let rewards = config::reaction_rewards();
                let mut expected = before.accounts.clone();
                let mut returned = 0;
                for (reaction, users) in &post.reactions {
                    let amount = rewards.get(reaction).copied().unwrap_or_default();
                    if amount <= 0 {
                        continue;
                    }
                    for id in users {
                        *expected.entry(*id).or_default() += amount as Credits;
                        returned += amount as Credits;
                    }
                }
                let penalty = CONFIG.post_cost
                    + post.tree_size as Credits * CONFIG.post_deletion_penalty_factor as Credits;
                *expected.get_mut(&post.user).unwrap() -= returned + penalty;
                assert_eq!(after.accounts, expected, "a deletion moved other amounts");
                assert_eq!(before.invites, after.invites);
            }
            Err(err) => assert_eq!(
                before, after,
                "a refused deletion ({}) changed credits",
                err
            ),
        }
        Step {
            moves_credits: true,
            ..step("delete a post", result.is_ok())
        }
    }

    fn realm(&mut self, state: &mut State) -> Step {
        let member = self.member();
        if self.dice.chance(50) || self.realms.is_empty() {
            let name = format!("R{}", self.dice.below(40));
            let realm = Realm {
                description: "Notes".into(),
                controllers: BTreeSet::from([self.id(state, member)]),
                cleanup_penalty: self.dice.below(60),
                ..Default::default()
            };
            let result = state.create_realm(member, name.clone(), realm);
            if result.is_ok() {
                self.realms.push(name);
            }
            return step("create a realm", result.is_ok());
        }
        let name = self.realms[self.dice.below(self.realms.len() as u64) as usize].clone();
        step(
            "join or leave a realm",
            state.toggle_realm_membership(member, name),
        )
    }

    fn report(&mut self, state: &mut State) -> Step {
        let member = self.member();
        if self.dice.chance(35) || self.reports.is_empty() {
            let (domain, id) = match self.dice.pick(&self.posts) {
                Some(post_id) if self.dice.chance(70) => ("post", post_id),
                _ => {
                    let other = self.member();
                    ("misbehaviour", self.id(state, other))
                }
            };
            let result = state.report(member, domain.into(), id, "Reason".into());
            if result.is_ok() {
                self.reports.push((domain, id));
            }
            return step("report", result.is_ok());
        }
        // The newest reports are the ones that are still open.
        let (domain, id) = self.reports
            [self.reports.len() - 1 - self.dice.below(3.min(self.reports.len() as u64)) as usize];
        let arbiter = self.members[self.dice.below(3) as usize];
        let vote = self.dice.chance(60);
        let result = state.vote_on_report(arbiter, domain.into(), id, vote);
        step("vote on a report", result.is_ok())
    }

    fn poll_vote(&mut self, state: &mut State) -> Step {
        // Mostly the newest poll: the older ones are over.
        let post_id = match self.polls.last() {
            Some(post_id) if self.dice.chance(80) => *post_id,
            _ => match self.dice.pick(&self.posts) {
                Some(post_id) => post_id,
                None => return step("vote in a poll", false),
            },
        };
        let member = self.member();
        let vote = self.dice.below(4) as u16;
        let anonymously = self.dice.chance(50);
        let result = state.vote_on_poll(member, self.now, post_id, vote, anonymously);
        step("vote in a poll", result.is_ok())
    }

    fn move_out_of_realm(&mut self, state: &mut State) -> Step {
        let posts = if self.dice.chance(85) {
            self.realm_posts.clone()
        } else {
            self.posts.clone()
        };
        let Some(post_id) = self.dice.pick(&posts) else {
            return step("move a post out of a realm", false);
        };
        // Mostly a controller of the realm, sometimes somebody else.
        let controller = Post::get(state, &post_id)
            .and_then(|post| post.realm.as_ref())
            .and_then(|realm_id| state.realms.get(realm_id))
            .and_then(|realm| realm.controllers.iter().next())
            .and_then(|id| state.users.get(id))
            .map(|user| user.principal);
        let member = match controller {
            Some(controller) if self.dice.chance(80) => controller,
            _ => self.member(),
        };
        let result = state.clean_up_realm(member, post_id, "Reason".into());
        step("move a post out of a realm", result.is_ok())
    }

    fn housekeeping(&mut self, state: &mut State) -> Step {
        if self.dice.chance(15) {
            // A long quiet time.
            self.now += 27 * WEEK;
        }
        state.conclude_polls(self.now);
        state.clean_up(self.now);
        state.charge_for_inactivity(self.now);
        state.distribute_realm_revenue(self.now);
        step("housekeeping", true)
    }
}

type Tally = BTreeMap<&'static str, (u32, u32)>;

fn check(seed: u64, number: usize, step: &Step, before: &Books, after: &Books, tally: &mut Tally) {
    let place = format!("seed {}, step {} ({})", seed, number, step.action);
    // The one rule everything else follows from.
    if step.bought > 0 {
        assert_eq!(
            after.total(),
            before.total() + step.bought,
            "{}: the total grew by another amount than the bought one",
            place
        );
    } else {
        assert!(
            after.total() <= before.total(),
            "{}: credits appeared: {} before, {} after",
            place,
            before.total(),
            after.total()
        );
    }
    // Only buying, sending and invites may add credits to an account.
    if !step.moves_credits {
        for (id, credits) in &after.accounts {
            assert!(
                *credits <= before.account(*id),
                "{}: account {} went from {} to {} credits",
                place,
                id,
                before.account(*id),
                credits
            );
        }
        assert_eq!(before.invites, after.invites, "{}: invites changed", place);
    }
    let entry = tally.entry(step.action).or_default();
    if step.went_through {
        entry.0 += 1;
    } else {
        entry.1 += 1;
    }
}

async fn run(seed: u64, steps: usize, tally: &mut Tally) {
    STATE.with(|cell| cell.replace(Default::default()));
    let mut run = mutate(|state| Run::start(seed, state));
    for number in 0..steps {
        // Edits wait for the storage, so they can't run inside of one state change.
        if run.dice.chance(5) && !run.posts.is_empty() {
            let post_id = run.dice.pick(&run.posts).unwrap();
            let author = read(|state| {
                Post::get(state, &post_id)
                    .and_then(|post| state.users.get(&post.user))
                    .map(|user| user.principal)
            });
            let editor = match author {
                Some(author) if run.dice.chance(85) => author,
                _ => run.member(),
            };
            let body = format!("notes {} edited", run.dice.below(1000));
            let before = read(Books::of);
            let result = Post::edit(
                post_id,
                body,
                Default::default(),
                "patch".into(),
                None,
                editor,
                run.now,
            )
            .await;
            let after = read(Books::of);
            let done = step("edit a post", result.is_ok());
            check(seed, number, &done, &before, &after, tally);
            continue;
        }
        mutate(|state| {
            let before = Books::of(state);
            let done = run.play(state);
            let after = Books::of(state);
            check(seed, number, &done, &before, &after, tally);
        });
    }
}

#[actix_rt::test]
async fn test_credits_only_appear_when_bought() {
    // More runs for a longer check: CREDIT_RULE_RUNS=5000 cargo test credit_rules
    let runs = std::env::var("CREDIT_RULE_RUNS")
        .ok()
        .and_then(|runs| runs.parse().ok())
        .unwrap_or(150);
    let mut tally = Tally::default();
    for seed in 1..=runs {
        run(seed, 400, &mut tally).await;
    }
    // A run in which everything is refused would prove nothing.
    for (action, least) in [
        ("send credits", 1000),
        ("create an invite", 100),
        ("join with an invite", 100),
        ("time passes", 100),
        ("buy credits", 1000),
        ("post", 1000),
        ("react", 500),
        ("delete a post", 100),
        ("edit a post", 100),
        ("create a realm", 100),
        ("move a post out of a realm", 50),
        ("report", 100),
        ("vote on a report", 100),
        ("vote in a poll", 100),
    ] {
        let (went_through, refused) = tally.get(action).copied().unwrap_or_default();
        assert!(
            went_through >= least,
            "`{}` went through only {} times ({} refused)",
            action,
            went_through,
            refused
        );
    }
    println!("{:#?}", tally);
}
