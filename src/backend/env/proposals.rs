use super::config::CONFIG;
use super::post::{Extension, Post, PostId};
use super::token::{self, account};
use super::user::Predicate;
use super::{canisters, invoices, DAY, HOUR};
use super::{user::UserId, State};
use crate::mutate;
use crate::token::Token;
use candid::Principal;
use ic_cdk::spawn;
use ic_cdk_timers::set_timer;
use ic_ledger_types::{AccountIdentifier, Memo, Tokens};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
pub enum Status {
    #[default]
    Open,
    Rejected,
    Executed,
    Cancelled,
}

#[derive(Deserialize, Serialize)]
pub struct Release {
    pub commit: String,
    pub hash: String,
    #[serde(skip)]
    pub binary: Vec<u8>,
}

type ProposedReward = Token;

#[derive(Deserialize, Serialize)]
pub struct Reward {
    pub receiver: String,
    pub votes: Vec<(Token, ProposedReward)>,
    pub minted: Token,
}

#[derive(Default, Serialize, Deserialize)]
pub enum Payload {
    #[default]
    Noop,
    Release(Release),
    Fund(String, Token),
    ICPTransfer(AccountIdentifier, Tokens),
    Reward(Reward),
    AddRealmController(String, UserId),
}

#[derive(Default, Serialize, Deserialize)]
pub struct Proposal {
    pub id: u32,
    pub proposer: UserId,
    pub timestamp: u64,
    pub post_id: PostId,
    pub status: Status,
    pub payload: Payload,
    pub bulletins: Vec<(UserId, bool, Token)>,
    pub voting_power: Token,
}

impl Proposal {
    fn vote(
        &mut self,
        state: &State,
        principal: Principal,
        approve: bool,
        data: &str,
    ) -> Result<(), String> {
        let user = state.principal_to_user(principal).ok_or("no user found")?;
        if self.bulletins.iter().any(|(voter, _, _)| *voter == user.id) {
            return Err("double vote".into());
        }
        let balance = user.total_balance();
        if balance == 0 {
            return Err("only token holders can vote".into());
        }

        match &mut self.payload {
            Payload::Release(release) => {
                if approve && release.hash != data {
                    return Err("wrong hash".into());
                }
            }
            Payload::Fund(receiver, _) => {
                if Principal::from_text(receiver) == Ok(principal) {
                    return Err("funding receivers can not vote".into());
                }
            }
            Payload::Reward(Reward {
                receiver, votes, ..
            }) => {
                if Principal::from_text(receiver) == Ok(principal) {
                    return Err("reward receivers can not vote".into());
                }
                let minting_ratio = state.minting_ratio();
                let base = token::base();
                let max_funding_amount = CONFIG.max_funding_amount / minting_ratio / base;
                let tokens = if approve {
                    data.parse::<Token>()
                        .map_err(|err| format!("couldn't parse the token amount: {err}"))?
                } else {
                    0
                };
                if tokens > max_funding_amount {
                    return Err(format!(
                        "reward amount is higher than the configured maximum of {} tokens",
                        max_funding_amount
                    ));
                }
                votes.push((balance, tokens * base))
            }
            _ => {}
        }

        self.bulletins.push((user.id, approve, balance));
        Ok(())
    }

    fn voting_ended(&self, time: u64) -> bool {
        time >= self.timestamp + CONFIG.proposal_voting_period_days * DAY
    }

    fn execute(&mut self, state: &mut State, time: u64) -> Result<(), String> {
        let (approvals, rejects): (Token, Token) =
            self.bulletins
                .iter()
                .fold((0, 0), |(approvals, rejects), (_, approved, balance)| {
                    if *approved {
                        (approvals + balance, rejects)
                    } else {
                        (approvals, rejects + balance)
                    }
                });
        let votes = approvals + rejects;
        let voting_power = state.total_voting_power(time, votes, |id| {
            self.bulletins.iter().any(|(voter, _, _)| voter == id)
        });
        self.voting_power = voting_power;
        let threshold = CONFIG.proposal_approval_threshold as u64;

        if rejects > 0 && rejects * 100 >= voting_power * (100 - threshold) {
            self.status = Status::Rejected;
            // if proposal was rejected without a controversion, penalize the proposer
            if approvals * 100 < CONFIG.proposal_controversy_threashold as u64 * rejects {
                let proposer = state
                    .users
                    .get_mut(&self.proposer)
                    .ok_or("user not found")?;
                proposer.arbiter = false;
                if proposer.id != 0 {
                    proposer.dev = false;
                }
                proposer.active_weeks = 0;
                proposer.change_rewards(
                    -(CONFIG.proposal_rejection_penalty as i64),
                    "proposal rejection penalty",
                );
                let credit_balance = proposer.credits();
                state.update_dao_realm_controllers();
                if credit_balance > 0 {
                    state.charge(
                        self.proposer,
                        credit_balance.min(CONFIG.proposal_rejection_penalty),
                        "proposal rejection penalty",
                    )?;
                }
            }
            return Ok(());
        }

        // Everyone gets some time to notice and to reject a proposal before it's executed.
        if time < self.timestamp + CONFIG.proposal_min_voting_hours * HOUR {
            return Ok(());
        }

        let voting_ended = self.voting_ended(time);
        let approved = approvals > 0
            && (approvals * 100 >= voting_power * threshold
                || voting_ended
                    && approvals * 100 >= votes * threshold
                    && approvals * 100 >= voting_power * CONFIG.proposal_quorum as u64);
        if !approved {
            if voting_ended {
                self.status = Status::Cancelled;
                state.logger.info(format!(
                    "The [proposal](#/post/{}) didn't get enough votes and has expired.",
                    self.post_id
                ));
            }
            return Ok(());
        }

        // An installation would interrupt the execution, so it has to wait for the next run.
        if canisters::check_for_pending_upgrade().is_err() {
            return Ok(());
        }

        // If something goes wrong now, it would also go wrong the next time.
        self.status = Status::Cancelled;
        self.execute_payload(state)?;
        self.status = Status::Executed;
        Ok(())
    }

    fn execute_payload(&mut self, state: &mut State) -> Result<(), String> {
        match &mut self.payload {
            // The binaries are not part of the saved state, so they get lost in every upgrade.
            Payload::Release(release) if release.binary.is_empty() => {
                return Err("the binary of the release is missing".into())
            }
            Payload::Fund(receiver, tokens) => mint_tokens(state, receiver, *tokens)?,
            Payload::Reward(reward) => {
                let total: Token = reward.votes.iter().map(|(vp, _)| vp).sum();
                let tokens_to_mint: Token = reward.votes.iter().fold(0.0, |acc, (vp, reward)| {
                    acc + *vp as f32 / total as f32 * *reward as f32
                }) as Token;
                mint_tokens(state, &reward.receiver, tokens_to_mint)?;
                reward.votes.clear();
                reward.minted = tokens_to_mint;
            }
            Payload::AddRealmController(realm_id, user_id) => {
                state.add_realm_controller(realm_id, *user_id)?;
                state.logger.info(format!(
                    "User `{}` was added via proposal execution to the realm /{}",
                    user_id, realm_id
                ));
            }
            Payload::ICPTransfer(account, amount) => {
                let amount = *amount;
                let account = *account;
                // An upgrade would remove the timer, so it has to wait until the transfer is done.
                let call = canisters::open_call("icp_transfer_proposal")?;
                set_timer(std::time::Duration::from_secs(1), move || {
                    spawn(async move {
                        let result = invoices::transfer(account, amount, Memo(828282), None).await;
                        drop(call);
                        if let Err(err) = result {
                            mutate(|state| {
                                state.logger.error(format!(
                                    "The execution of the ICP transfer proposal failed: {}",
                                    err
                                ))
                            })
                        };
                    })
                });
            }
            _ => {}
        }
        Ok(())
    }
}

fn mint_tokens(state: &mut State, receiver: &str, mut tokens: Token) -> Result<(), String> {
    let receiver = parse_receiver(receiver)?;
    state.minting_mode = true;
    crate::token::mint(state, account(receiver), tokens);
    state.minting_mode = false;
    tokens /= token::base();
    state.logger.info(format!(
        "`{}` ${} tokens were minted for `{}` via proposal execution.",
        tokens, CONFIG.token_symbol, receiver
    ));
    if let Some(user) = state.principal_to_user_mut(receiver) {
        user.notify(format!(
            "`{}` ${} tokens were minted for you via proposal execution.",
            tokens, CONFIG.token_symbol,
        ))
    }
    Ok(())
}

impl Payload {
    fn validate(&mut self, state: &State) -> Result<(), String> {
        let minting_ratio = state.minting_ratio();
        let current_supply: Token = state.balances.values().sum();
        match self {
            Payload::AddRealmController(realm_id, user_id) => {
                state.check_new_realm_controller(realm_id, *user_id)?;
            }
            Payload::Release(release) => {
                if release.commit.is_empty() {
                    return Err("commit is not specified".to_string());
                }
                if release.binary.is_empty() {
                    return Err("binary is missing".to_string());
                }
                let mut hasher = Sha256::new();
                hasher.update(&release.binary);
                release.hash = format!("{:x}", hasher.finalize());
            }
            Payload::Fund(receiver, tokens) => {
                parse_receiver(receiver)?;
                if current_supply >= CONFIG.maximum_supply {
                    return Err(
                        "no funding is allowed when the curent supply is above maximum".into(),
                    );
                }
                let max_funding_amount = CONFIG.max_funding_amount / minting_ratio;
                if *tokens > max_funding_amount {
                    return Err(format!(
                        "funding amount is higher than the configured maximum of {} tokens",
                        max_funding_amount
                    ));
                }
            }
            Payload::Reward(reward) => {
                parse_receiver(&reward.receiver)?;
                if current_supply >= CONFIG.maximum_supply {
                    return Err(
                        "no funding is allowed when the curent supply is above maximum".into(),
                    );
                }
            }
            Payload::ICPTransfer(_, amount) => {
                if *amount < invoices::fee() {
                    return Err("the amount is smaller than the transfer fee".to_string());
                }
                if amount.e8s() > CONFIG.proposal_max_icp * 100_000_000 {
                    return Err(format!(
                        "a proposal can't transfer more than {} ICP",
                        CONFIG.proposal_max_icp
                    ));
                }
                // Otherwise, many proposals could be used to bypass the maximum.
                if state.proposals.iter().any(|proposal| {
                    proposal.status == Status::Open
                        && matches!(proposal.payload, Payload::ICPTransfer(_, _))
                }) {
                    return Err("there is already an open proposal for an ICP transfer".to_string());
                }
            }
            Payload::Noop => {}
        }
        Ok(())
    }
}

fn parse_receiver(receiver: &str) -> Result<Principal, String> {
    let principal = Principal::from_text(receiver).map_err(|err| err.to_string())?;
    if principal == Principal::anonymous() {
        return Err("wrong receiver".into());
    }
    Ok(principal)
}

pub fn propose(
    state: &mut State,
    caller: Principal,
    description: String,
    mut payload: Payload,
    time: u64,
) -> Result<u32, String> {
    payload.validate(state)?;
    let user = state
        .principal_to_user_mut(caller)
        .ok_or("proposer user not found")?;
    if !user.arbiter {
        return Err("only arbiters can create proposals".to_string());
    }
    if matches!(payload, Payload::Release(_)) && !user.dev {
        return Err("only devs can create release proposals".to_string());
    }
    if description.is_empty() {
        return Err("description is empty".to_string());
    }
    if !user.realms.contains(&CONFIG.dao_realm.to_owned()) {
        user.realms.push(CONFIG.dao_realm.to_owned());
    }
    let proposer = user.id;
    let proposer_name = user.name.clone();
    let id = state.proposals.len() as u32;

    let post_id = Post::create(
        state,
        description,
        Default::default(),
        caller,
        time,
        None,
        Some(CONFIG.dao_realm.to_owned()),
        Some(Extension::Proposal(id)),
    )?;

    // invalidate some previous proposals depending on their type
    state
        .proposals
        .iter_mut()
        .filter(|p| {
            p.status == Status::Open
                && matches!(p.payload, Payload::Release(_))
                && matches!(payload, Payload::Release(_))
        })
        .for_each(|proposal| {
            proposal.status = Status::Cancelled;
        });

    state.proposals.push(Proposal {
        post_id,
        proposer,
        timestamp: time,
        status: Status::Open,
        payload,
        bulletins: Vec::default(),
        voting_power: 0,
        id,
    });
    state.notify_with_predicate(
        &|user| {
            user.governance && user.active_within_weeks(time, 1) && user.balance > token::base()
        },
        format!("@{} submitted a new proposal", &proposer_name,),
        Predicate::Proposal(post_id),
    );
    state.logger.info(format!(
        "@{} submitted a new [proposal](#/post/{}).",
        &proposer_name, post_id
    ));
    Ok(id)
}

// Must be called before `state.proposals` is moved out: an early return after the move would
// commit an empty proposal list, because returning an error doesn't roll back the state.
fn ensure_open(state: &State, proposal_id: u32) -> Result<(), String> {
    let proposal = state
        .proposals
        .get(proposal_id as usize)
        .ok_or("no proposals found")?;
    if proposal.status != Status::Open {
        return Err("last proposal is not open".into());
    }
    Ok(())
}

pub fn vote_on_proposal(
    state: &mut State,
    time: u64,
    caller: Principal,
    proposal_id: u32,
    approved: bool,
    data: &str,
) -> Result<(), String> {
    ensure_open(state, proposal_id)?;
    if state.proposals[proposal_id as usize].voting_ended(time) {
        return Err("the voting has ended".into());
    }
    let mut proposals = std::mem::take(&mut state.proposals);
    let result = proposals[proposal_id as usize].vote(state, caller, approved, data);
    state.proposals = proposals;
    result?;
    if let Some(user) = state.principal_to_user_mut(caller) {
        user.last_activity = user.last_activity.max(time);
    }
    execute_proposal(state, proposal_id, time)
}

pub fn cancel_proposal(state: &mut State, caller: Principal, proposal_id: u32) {
    // No mem::take and no panics: an out-of-range id or an unknown caller is a no-op, so this
    // can never trap or disturb the proposal list.
    let Some(user_id) = state.principal_to_user(caller).map(|user| user.id) else {
        return;
    };
    if let Some(proposal) = state.proposals.get_mut(proposal_id as usize) {
        // Proposer can cancel their own; user 0 can cancel any open proposal.
        if proposal.status == Status::Open && (proposal.proposer == user_id || user_id == 0) {
            proposal.status = Status::Cancelled;
        }
    }
}

pub(super) fn execute_proposal(
    state: &mut State,
    proposal_id: u32,
    time: u64,
) -> Result<(), String> {
    ensure_open(state, proposal_id)?;
    let mut proposals = std::mem::take(&mut state.proposals);
    let proposal = &mut proposals[proposal_id as usize];
    let previous_state = proposal.status.clone();
    let result = proposal.execute(state, time);
    if let Err(err) = &result {
        state
            .logger
            .error(format!("Proposal execution failed: {:?}", err));
    }
    let closed = previous_state != proposal.status;
    state.proposals = proposals;
    // Finds the notifications by the status of the proposals, so they have to be back already.
    if closed {
        state.denotify_users(&|user| user.active_within_weeks(time, 1) && user.balance > 0);
    }
    result
}

#[cfg(test)]
mod tests {

    use super::*;
    use crate::{
        env::{
            tests::{create_user, insert_balance, pr},
            time,
            user::{CreditsDelta, Notification, Predicate},
            MAX_REALM_CONTROLLERS, WEEK,
        },
        STATE,
    };
    use ic_ledger_types::DEFAULT_SUBACCOUNT;

    #[test]
    fn test_invalid_proposal_id_keeps_history() {
        let state = &mut State::default();
        for id in 0..2 {
            state.proposals.push(Proposal {
                id,
                ..Default::default()
            });
        }

        // the caller is not even registered
        assert!(vote_on_proposal(state, 0, pr(9), 999, true, "").is_err());
        assert_eq!(state.proposals.len(), 2);

        assert!(execute_proposal(state, 999, 0).is_err());
        assert_eq!(state.proposals.len(), 2);

        // closed proposals stay untouched as well
        state.proposals[1].status = Status::Cancelled;
        assert!(vote_on_proposal(state, 0, pr(9), 1, true, "").is_err());
        assert!(execute_proposal(state, 1, 0).is_err());
        assert_eq!(state.proposals.len(), 2);
        assert_eq!(state.proposals[1].id, 1);
        assert_eq!(state.proposals[1].status, Status::Cancelled);
    }

    #[test]
    fn test_cancel_proposal_bad_id_or_stranger_is_noop() {
        let state = &mut State::default();
        state.proposals.push(Proposal {
            id: 0,
            status: Status::Open,
            ..Default::default()
        });
        // out-of-range id: no panic, list intact, proposal still open
        cancel_proposal(state, pr(9), 999);
        assert_eq!(state.proposals.len(), 1);
        assert_eq!(state.proposals[0].status, Status::Open);
        // unregistered caller cannot cancel
        cancel_proposal(state, pr(9), 0);
        assert_eq!(state.proposals[0].status, Status::Open);
    }

    #[test]
    fn test_fake_proposal_post_cannot_cancel_proposal() {
        STATE.with(|cell| {
            cell.replace(Default::default());
            let state = &mut *cell.borrow_mut();
            let proposer = create_user(state, pr(1));
            create_user(state, pr(2));
            for user in state.users.values_mut() {
                user.change_credits(10000, crate::env::user::CreditsDelta::Plus, "test")
                    .unwrap();
            }
            state.users.get_mut(&proposer).unwrap().arbiter = true;
            let id = propose(state, pr(1), "test".into(), Payload::Noop, 0).unwrap();

            let fake = Post::create(
                state,
                "fake".into(),
                Default::default(),
                pr(2),
                0,
                None,
                None,
                Some(Extension::Proposal(id)),
            )
            .unwrap();
            state.delete_post(pr(2), fake, vec!["fake".into()]).unwrap();
            assert_eq!(state.proposals[id as usize].status, Status::Open);

            // deleting the real proposal post still cancels
            let post_id = state.proposals[id as usize].post_id;
            state
                .delete_post(pr(1), post_id, vec!["test".into()])
                .unwrap();
            assert_eq!(state.proposals[id as usize].status, Status::Cancelled);

            // closed proposals keep their result
            let id = propose(state, pr(1), "test".into(), Payload::Noop, 0).unwrap();
            let proposal = &mut state.proposals[id as usize];
            proposal.status = Status::Executed;
            let post_id = proposal.post_id;
            state
                .delete_post(pr(1), post_id, vec!["test".into()])
                .unwrap();
            assert_eq!(state.proposals[id as usize].status, Status::Executed);
        })
    }

    #[test]
    fn test_cold_wallet_cannot_propose_or_vote() {
        STATE.with(|cell| {
            cell.replace(Default::default());
            let state = &mut *cell.borrow_mut();
            let id = create_user(state, pr(1));
            insert_balance(state, pr(1), 10000);
            let user = state.users.get_mut(&id).unwrap();
            user.arbiter = true;
            user.dev = true;
            let wallet = pr(99);
            state.expect_cold_wallet(pr(1), wallet).unwrap();
            state.link_cold_wallet(wallet, id).unwrap();

            assert_eq!(
                propose(state, wallet, "fake".into(), Payload::Noop, 0),
                Err("proposer user not found".into())
            );
            let proposal = propose(state, pr(1), "real".into(), Payload::Noop, 0).unwrap();
            assert_eq!(
                vote_on_proposal(state, 0, wallet, proposal, true, ""),
                Err("no user found".into())
            );
            assert!(state.proposals[proposal as usize].bulletins.is_empty());

            // the user can get rid of an unwanted wallet
            state.unlink_cold_wallet(pr(1)).unwrap();
            assert!(state.users[&id].cold_wallet.is_none());
            assert!(!state.principals.contains_key(&wallet));
        })
    }

    #[test]
    fn test_proposal_canceling() {
        STATE.with(|cell| {
            cell.replace(Default::default());
            let state = &mut *cell.borrow_mut();

            // create voters, make each of them earn some karma
            for i in 1..=2 {
                let p = pr(i);
                let id = create_user(state, p);
                let user = state.users.get_mut(&id).unwrap();
                user.change_rewards(1000, "test");
            }

            assert_eq!(
                propose(state, pr(1), "test".into(), Payload::Noop, 0),
                Err("only arbiters can create proposals".into())
            );

            state.principal_to_user_mut(pr(1)).unwrap().arbiter = true;
            state.principal_to_user_mut(pr(1)).unwrap().dev = true;

            let id = propose(state, pr(1), "test".into(), Payload::Noop, 0)
                .expect("couldn't create proposal");

            let id2 = propose(
                state,
                pr(1),
                "test".into(),
                Payload::Fund("e3mmv-5qaaa-aaaah-aadma-cai".into(), 10),
                0,
            )
            .expect("couldn't create proposal");

            assert_eq!(
                state.proposals.get(id2 as usize).unwrap().status,
                Status::Open
            );

            let upgrade_id = propose(
                state,
                pr(1),
                "test".into(),
                Payload::Release(Release {
                    commit: "sdasd".into(),
                    hash: "".into(),
                    binary: vec![1],
                }),
                0,
            )
            .expect("couldn't create proposal");

            let id3 = propose(
                state,
                pr(1),
                "test".into(),
                Payload::Fund("e3mmv-5qaaa-aaaah-aadma-cai".into(), 10),
                2 * HOUR,
            )
            .expect("couldn't create proposal");

            assert_eq!(
                state.proposals.get(id3 as usize).unwrap().status,
                Status::Open
            );
            assert_eq!(
                state.proposals.get(id2 as usize).unwrap().status,
                Status::Open
            );

            cancel_proposal(state, pr(2), id);
            assert_eq!(
                state.proposals.get(id as usize).unwrap().status,
                Status::Open
            );

            cancel_proposal(state, pr(1), id);
            assert_eq!(
                state.proposals.get(id as usize).unwrap().status,
                Status::Cancelled
            );

            assert_eq!(
                state.proposals.get(upgrade_id as usize).unwrap().status,
                Status::Open
            );

            let upgrade_id2 = propose(
                state,
                pr(1),
                "test".into(),
                Payload::Release(Release {
                    commit: "sdasd".into(),
                    hash: "".into(),
                    binary: vec![1],
                }),
                0,
            )
            .expect("couldn't create proposal");

            assert_eq!(
                state.proposals.get(upgrade_id as usize).unwrap().status,
                Status::Cancelled
            );
            assert_eq!(
                state.proposals.get(upgrade_id2 as usize).unwrap().status,
                Status::Open
            );
        });
    }

    #[test]
    fn test_proposal_voting() {
        let data = &"".to_string();
        let proposer = pr(1);
        STATE.with(|cell| {
            cell.replace(Default::default());
            let state = &mut *cell.borrow_mut();

            // create voters, make each of them earn some karma
            for i in 1..11 {
                let p = pr(i);
                create_user(state, p);
                insert_balance(state, p, 1000 * 100);
            }

            // make sure the karma accounting was correct
            assert_eq!(state.principal_to_user(proposer).unwrap().rewards(), 1000);

            // make sure all got the right amount of minted tokens
            for i in 1..11 {
                let p = pr(i);
                assert_eq!(
                    state.balances.get(&account(p)).copied().unwrap_or_default(),
                    100000,
                )
            }

            state.principal_to_user_mut(proposer).unwrap().arbiter = true;

            // check error cases on voting
            assert_eq!(
                propose(state, pr(111), "".into(), Payload::Noop, 0),
                Err("proposer user not found".to_string())
            );
            assert_eq!(
                propose(state, proposer, "".into(), Payload::Noop, 0),
                Err("description is empty".to_string())
            );
            let id = propose(state, proposer, "test".into(), Payload::Noop, 0)
                .expect("couldn't create proposal");

            assert_eq!(state.proposals.len(), 1);

            let p = state.proposals.iter_mut().next().unwrap();
            p.status = Status::Executed;

            assert_eq!(state.proposals.len(), 1);

            assert_eq!(
                vote_on_proposal(state, 0, proposer, id, false, data),
                Err("last proposal is not open".into())
            );

            // create a new proposal
            let prop_id = propose(state, proposer, "test".into(), Payload::Noop, 0)
                .expect("couldn't create proposal");

            assert_eq!(state.proposals.len(), 2);

            // vote by non existing user
            assert_eq!(
                vote_on_proposal(state, 0, pr(111), prop_id, false, data),
                Err("no user found".to_string())
            );

            // vote no 3 times
            for i in 1..4 {
                assert!(vote_on_proposal(state, 0, pr(i), prop_id, false, data).is_ok());
                assert_eq!(state.proposals.iter().last().unwrap().status, Status::Open);
            }

            // error cases again
            assert_eq!(
                vote_on_proposal(state, 1, proposer, prop_id, false, data),
                Err("double vote".to_string())
            );

            let p = pr(77);
            state.balances.insert(account(p), 10000000);
            assert_eq!(
                vote_on_proposal(state, 0, p, prop_id, false, data),
                Err("no user found".to_string())
            );

            let user = state.principal_to_user_mut(proposer).unwrap();
            assert_eq!(user.credits(), 1000 - 2 * CONFIG.post_cost);

            assert!(user.arbiter);

            // last rejection and the proposal is rejected
            assert_eq!(
                vote_on_proposal(state, 0, pr(5), prop_id, false, data),
                Ok(())
            );
            assert_eq!(
                state.proposals.iter().last().unwrap().status,
                Status::Rejected,
            );

            // make sure the user was penalized
            let user = state.principal_to_user_mut(proposer).unwrap();
            assert_eq!(
                user.rewards(),
                1000 - CONFIG.proposal_rejection_penalty as i64
            );
            assert_eq!(
                user.credits(),
                1000 - CONFIG.proposal_rejection_penalty - 2 * CONFIG.post_cost
            );
            assert!(!user.arbiter);
            user.change_credits(100, crate::env::user::CreditsDelta::Plus, "")
                .unwrap();

            // create a new proposal
            user.arbiter = true;
            user.change_rewards(-1000, "");

            let prop_id = propose(state, proposer, "test".into(), Payload::Noop, 0)
                .expect("couldn't propose");

            // make sure it is executed when 2/3 have voted
            let time = CONFIG.proposal_min_voting_hours * HOUR;
            for i in 2..7 {
                assert!(vote_on_proposal(state, time, pr(i), prop_id, true, data).is_ok());
                assert_eq!(state.proposals.iter().last().unwrap().status, Status::Open);
            }
            assert!(vote_on_proposal(state, time, pr(7), prop_id, true, data).is_ok());
            assert_eq!(state.proposals.iter().last().unwrap().status, Status::Open);

            assert!(vote_on_proposal(state, time, pr(8), prop_id, true, data).is_ok());
            assert_eq!(
                state.proposals.iter().last().unwrap().status,
                Status::Executed
            );
            assert_eq!(
                vote_on_proposal(state, time, pr(9), prop_id, true, data),
                Err("last proposal is not open".into())
            )
        })
    }

    // Creates users with the specified balances and an arbiter without any tokens, who creates a
    // proposal at the time 0.
    fn create_proposal(state: &mut State, balances: &[Token], payload: Payload) -> u32 {
        for (i, balance) in balances.iter().enumerate() {
            create_user(state, pr(i as u8));
            insert_balance(state, pr(i as u8), *balance);
        }
        let arbiter = create_user(state, pr(100));
        state.users.get_mut(&arbiter).unwrap().arbiter = true;
        propose(state, pr(100), "test".into(), payload, 0).unwrap()
    }

    fn cast_votes(state: &mut State, id: u32, time: u64, votes: &[(u8, bool)]) {
        for (voter, approve) in votes {
            vote_on_proposal(state, time, pr(*voter), id, *approve, "").unwrap();
        }
    }

    #[test]
    fn test_voting_period() {
        let end = CONFIG.proposal_voting_period_days * DAY;
        let min = CONFIG.proposal_min_voting_hours * HOUR;
        let status = |balances: &[Token], votes: &[(u8, bool)], times: &[u64]| {
            STATE.with(|cell| {
                cell.replace(Default::default());
                let state = &mut *cell.borrow_mut();
                let id = create_proposal(state, balances, Payload::Noop);
                cast_votes(state, id, 0, votes);
                times
                    .iter()
                    .map(|time| {
                        if state.proposals[0].status == Status::Open {
                            execute_proposal(state, id, *time).unwrap();
                        }
                        // Only a rejection costs something
                        let arbiter = state.principal_to_user(pr(100)).unwrap();
                        let rejected = state.proposals[0].status == Status::Rejected;
                        assert_eq!(arbiter.arbiter, !rejected);
                        assert_eq!(arbiter.rewards() < 0, rejected);
                        state.proposals[0].status.clone()
                    })
                    .collect::<Vec<_>>()
            })
        };
        use Status::*;

        // 66% are enough, but not in the first days
        assert_eq!(
            status(&[66, 34], &[(0, true)], &[0, min - 1, min]),
            vec![Open, Open, Executed]
        );
        // 34% are enough for an immediate rejection
        assert_eq!(status(&[66, 34], &[(1, false)], &[0]), vec![Rejected]);

        // Less than 66% have to wait until the end
        assert_eq!(
            status(&[65, 35], &[(0, true)], &[min, end - 1, end]),
            vec![Open, Open, Executed]
        );
        // The quorum is 40%
        assert_eq!(
            status(&[40, 60], &[(0, true)], &[end - 1, end]),
            vec![Open, Executed]
        );
        assert_eq!(
            status(&[39, 61], &[(0, true)], &[end - 1, end]),
            vec![Open, Cancelled]
        );
        // There were enough votes, but not enough of them approve
        assert_eq!(
            status(&[50, 30, 20], &[(0, true), (1, false)], &[end - 1, end]),
            vec![Open, Cancelled]
        );
        assert_eq!(
            status(&[50, 25, 25], &[(0, true), (1, false)], &[end - 1, end]),
            vec![Open, Executed]
        );
        assert_eq!(
            status(&[33, 67], &[(0, false)], &[end - 1, end]),
            vec![Open, Cancelled]
        );

        // Without any votes every proposal expires
        for balances in [&[][..], &[100]] {
            assert_eq!(
                status(balances, &[], &[0, min, 99 * DAY]),
                vec![Open, Open, Cancelled]
            );
            // This used to be an overflow
            assert_eq!(status(balances, &[], &[1000 * DAY]), vec![Cancelled]);
            assert_eq!(status(balances, &[], &[u64::MAX]), vec![Cancelled]);
        }
    }

    #[test]
    fn test_votes_are_a_part_of_the_total() {
        STATE.with(|cell| {
            cell.replace(Default::default());
            let state = &mut *cell.borrow_mut();
            let id = create_proposal(state, &[30, 30, 40, 100], Payload::Noop);
            let now = CONFIG.voting_power_activity_weeks * WEEK + 2 * DAY;
            let start = now - 3 * DAY;
            state.proposals[0].timestamp = start;
            // Only users 2 and 3 are active
            for id in [2, 3] {
                state.users.get_mut(&id).unwrap().last_activity = now;
            }
            assert_eq!(state.active_voting_power(now), 140);

            cast_votes(state, id, now, &[(0, true)]);
            assert_eq!(state.proposals[0].voting_power, 170);
            // This is a sign of activity
            assert_eq!(state.users[&0].last_activity, now);
            assert_eq!(state.active_voting_power(now), 170);

            // The balance of the vote counts, even if the user gets more tokens or becomes inactive
            insert_balance(state, pr(0), 1000);
            execute_proposal(state, id, now).unwrap();
            assert_eq!(state.proposals[0].voting_power, 170);
            state.users.get_mut(&0).unwrap().last_activity = 0;
            execute_proposal(state, id, now).unwrap();
            assert_eq!(state.proposals[0].voting_power, 170);

            cast_votes(state, id, now, &[(1, true), (2, true)]);
            assert_eq!(state.proposals[0].voting_power, 200);
            assert_eq!(state.proposals[0].status, Status::Open);

            // No votes after the end
            let end = start + CONFIG.proposal_voting_period_days * DAY;
            assert_eq!(
                vote_on_proposal(state, end, pr(3), id, true, ""),
                Err("the voting has ended".into())
            );
            execute_proposal(state, id, end).unwrap();
            assert_eq!(state.proposals[0].status, Status::Executed);
        })
    }

    #[test]
    fn test_payload_validation() {
        STATE.with(|cell| {
            cell.replace(Default::default());
            let state = &mut *cell.borrow_mut();
            create_proposal(state, &[100], Payload::Noop);
            for realm in [CONFIG.dao_realm, "TEST", "FULL"] {
                state.realms.insert(realm.into(), Default::default());
            }
            let user = create_user(state, pr(50));
            for id in 1000..1000 + MAX_REALM_CONTROLLERS as UserId {
                let realm = state.realms.get_mut("FULL").unwrap();
                realm.controllers.insert(id);
            }
            let icp = |amount| {
                let account = AccountIdentifier::new(&pr(1), &DEFAULT_SUBACCOUNT);
                Payload::ICPTransfer(account, Tokens::from_e8s(amount))
            };
            let reward = |receiver: &str| {
                Payload::Reward(Reward {
                    receiver: receiver.into(),
                    votes: Default::default(),
                    minted: 0,
                })
            };
            let max_icp = CONFIG.proposal_max_icp * 100_000_000;
            let proposals = state.proposals.len();
            for payload in [
                icp(0),
                icp(9_999),
                icp(max_icp + 1),
                icp(u64::MAX),
                reward("not a principal"),
                reward("2vxsx-fae"),
                Payload::Fund("2vxsx-fae".into(), 100),
                Payload::Fund("".into(), 100),
                Payload::AddRealmController(CONFIG.dao_realm.into(), user),
                Payload::AddRealmController("MISSING".into(), user),
                Payload::AddRealmController("FULL".into(), user),
                Payload::AddRealmController("TEST".into(), 777),
            ] {
                assert!(propose(state, pr(100), "test".into(), payload, 0).is_err());
            }
            assert_eq!(state.proposals.len(), proposals);

            propose(state, pr(100), "test".into(), icp(max_icp), 0).unwrap();
            assert_eq!(
                propose(state, pr(100), "test".into(), icp(10_000), 0),
                Err("there is already an open proposal for an ICP transfer".into())
            );
            state.proposals.last_mut().unwrap().status = Status::Rejected;
            propose(state, pr(100), "test".into(), icp(10_000), 0).unwrap();

            let id = propose(
                state,
                pr(100),
                "test".into(),
                Payload::AddRealmController("TEST".into(), user),
                0,
            )
            .unwrap();
            let time = CONFIG.proposal_min_voting_hours * HOUR;
            cast_votes(state, id, time, &[(0, true)]);
            assert_eq!(state.proposals[id as usize].status, Status::Executed);
            assert!(state.realms["TEST"].controllers.contains(&user));
            assert!(state.users[&user].controlled_realms.contains("TEST"));
        })
    }

    // A proposal that can't be executed must not stay open.
    #[test]
    fn test_failing_proposal() {
        STATE.with(|cell| {
            cell.replace(Default::default());
            let state = &mut *cell.borrow_mut();
            let id = create_proposal(state, &[100], Payload::Noop);
            state.proposals[0].payload = Payload::Fund("wrong".into(), 100);
            cast_votes(state, id, 0, &[(0, true)]);
            state.execute_proposals(CONFIG.proposal_min_voting_hours * HOUR);
            assert_eq!(state.proposals[0].status, Status::Cancelled);
            assert_eq!(state.balances.len(), 1);
        })
    }

    #[test]
    fn test_equal_payments() {
        STATE.with(|cell| {
            cell.replace(Default::default());
            let state = &mut *cell.borrow_mut();
            let payment = || Payload::Fund(pr(222).to_string(), 500);
            create_proposal(state, &[100], payment());
            propose(state, pr(100), "test".into(), payment(), 0).unwrap();
            for id in 0..2 {
                cast_votes(state, id, 0, &[(0, true)]);
            }
            state.execute_proposals(CONFIG.proposal_min_voting_hours * HOUR);
            assert_eq!(state.proposals[0].status, Status::Executed);
            assert_eq!(state.proposals[1].status, Status::Executed);
            assert_eq!(state.balances[&account(pr(222))], 1000);
        })
    }

    #[test]
    fn test_release_without_binary() {
        STATE.with(|cell| {
            cell.replace(Default::default());
            let state = &mut *cell.borrow_mut();
            let id = create_proposal(state, &[100], Payload::Noop);
            state.proposals[0].payload = Payload::Release(Release {
                commit: "commit".into(),
                hash: "hash".into(),
                // This happens after every upgrade
                binary: Default::default(),
            });
            vote_on_proposal(state, 0, pr(0), id, true, "hash").unwrap();
            state.execute_proposals(CONFIG.proposal_min_voting_hours * HOUR);
            assert_eq!(state.proposals[0].status, Status::Cancelled);
        })
    }

    #[test]
    fn test_notifications_about_proposals() {
        STATE.with(|cell| {
            cell.replace(Default::default());
            let state = &mut *cell.borrow_mut();
            let id = create_proposal(state, &[100 * crate::token::base()], Payload::Noop);
            let unread = |state: &State| {
                let notifications = &state.principal_to_user(pr(0)).unwrap().notifications;
                notifications
                    .values()
                    .filter(|(notification, read)| {
                        matches!(
                            notification,
                            Notification::Conditional(_, Predicate::Proposal(_))
                        ) && !read
                    })
                    .count()
            };
            assert_eq!(unread(state), 1);
            cast_votes(state, id, 0, &[(0, true)]);
            assert_eq!(unread(state), 1);
            state.execute_proposals(CONFIG.proposal_min_voting_hours * HOUR);
            assert_eq!(state.proposals[0].status, Status::Executed);
            assert_eq!(unread(state), 0);
        })
    }

    // A release that can't be proposed must not cancel the previous one.
    #[test]
    fn test_unaffordable_release() {
        STATE.with(|cell| {
            cell.replace(Default::default());
            let state = &mut *cell.borrow_mut();
            create_proposal(state, &[100], Payload::Noop);
            let release = || {
                Payload::Release(Release {
                    commit: "commit".into(),
                    hash: Default::default(),
                    binary: vec![1],
                })
            };
            let proposer = state.principal_to_user_mut(pr(100)).unwrap();
            proposer.dev = true;
            let id = propose(state, pr(100), "test".into(), release(), 0).unwrap();

            let proposer = state.principal_to_user_mut(pr(100)).unwrap();
            let credits = proposer.credits();
            proposer
                .change_credits(credits, CreditsDelta::Minus, "")
                .unwrap();
            assert!(propose(state, pr(100), "test".into(), release(), 0).is_err());
            assert_eq!(state.proposals[id as usize].status, Status::Open);

            let proposer = state.principal_to_user_mut(pr(100)).unwrap();
            proposer
                .change_credits(credits, CreditsDelta::Plus, "")
                .unwrap();
            let new_id = propose(state, pr(100), "test".into(), release(), 0).unwrap();
            assert_eq!(state.proposals[id as usize].status, Status::Cancelled);
            assert_eq!(state.proposals[new_id as usize].status, Status::Open);
        })
    }

    #[test]
    fn test_non_controversial_rejection() {
        STATE.with(|cell| {
            cell.replace(Default::default());
            let state = &mut *cell.borrow_mut();

            // create voters, make each of them earn some karma
            for i in 1..=5 {
                let p = pr(i);
                let id = create_user(state, p);
                insert_balance(state, p, 100 * 100);
                let user = state.users.get_mut(&id).unwrap();
                user.change_rewards(100, "test");
            }
            state.principal_to_user_mut(pr(1)).unwrap().arbiter = true;

            let prop_id =
                propose(state, pr(1), "test".into(), Payload::Noop, 0).expect("couldn't propose");

            assert!(state.principal_to_user(pr(1)).unwrap().credits() > 0);
            let proposer = state.principal_to_user(pr(1)).unwrap();
            let data = &"".to_string();
            let rewards = proposer.rewards();
            for i in 2..4 {
                assert_eq!(
                    vote_on_proposal(state, time(), pr(i), prop_id, false, data),
                    Ok(())
                );
            }

            assert_eq!(
                state.proposals.iter().last().unwrap().status,
                Status::Rejected
            );
            assert_eq!(state.principal_to_user(pr(1)).unwrap().credits(), 498);
            assert_eq!(
                state.principal_to_user(pr(1)).unwrap().rewards(),
                rewards - CONFIG.proposal_rejection_penalty as i64
            );
        })
    }

    #[test]
    fn test_funding_proposal() {
        STATE.with(|cell| {
            cell.replace(Default::default());
            let state = &mut *cell.borrow_mut();

            // create voters, make each of them earn some karma
            for i in 1..=2 {
                let p = pr(i);
                let id = create_user(state, p);
                let user = state.users.get_mut(&id).unwrap();
                user.change_rewards(100 * (1 << i), "test");
                insert_balance(state, p, (100 * (1 << i)) * 100);
            }
            state.principal_to_user_mut(pr(1)).unwrap().arbiter = true;

            state
                .balances
                .insert(account(pr(222)), CONFIG.maximum_supply);
            assert_eq!(
                propose(
                    state,
                    pr(1),
                    "test".into(),
                    Payload::Reward(Reward {
                        receiver: pr(4).to_string(),
                        votes: Default::default(),
                        minted: 0,
                    }),
                    time(),
                ),
                Err("no funding is allowed when the curent supply is above maximum".to_string())
            );
            state.balances.remove(&account(pr(222)));

            let prop_id = propose(
                state,
                pr(1),
                "test".into(),
                Payload::Reward(Reward {
                    receiver: pr(1).to_string(),
                    votes: Default::default(),
                    minted: 0,
                }),
                time(),
            )
            .expect("couldn't propose");

            assert_eq!(
                vote_on_proposal(state, time(), pr(1), prop_id, true, "300"),
                Err("reward receivers can not vote".into())
            );
        })
    }

    #[test]
    fn test_reward_proposal() {
        STATE.with(|cell| {
            cell.replace(Default::default());
            let state = &mut *cell.borrow_mut();
            let voting_time = time() + CONFIG.proposal_min_voting_hours * HOUR;

            // create voters, make each of them earn some karma
            for i in 1..=3 {
                let p = pr(i);
                let id = create_user(state, p);
                insert_balance(state, p, (100 * (1 << i)) * 100);
                let user = state.users.get_mut(&id).unwrap();
                user.change_rewards(100 * (1 << i), "test");
            }
            state.principal_to_user_mut(pr(1)).unwrap().arbiter = true;
            state.principal_to_user_mut(pr(2)).unwrap().arbiter = true;

            // Case 0: max supply reached
            state
                .balances
                .insert(account(pr(222)), CONFIG.maximum_supply);
            assert_eq!(
                propose(
                    state,
                    pr(1),
                    "test".into(),
                    Payload::Reward(Reward {
                        receiver: pr(4).to_string(),
                        votes: Default::default(),
                        minted: 0,
                    }),
                    time(),
                ),
                Err("no funding is allowed when the curent supply is above maximum".to_string())
            );
            state.balances.remove(&account(pr(222)));

            // Case 1: all agree
            let prop_id = propose(
                state,
                pr(1),
                "test".into(),
                Payload::Reward(Reward {
                    receiver: pr(4).to_string(),
                    votes: Default::default(),
                    minted: 0,
                }),
                time(),
            )
            .expect("couldn't propose");

            assert_eq!(
                vote_on_proposal(state, voting_time, pr(1), prop_id, true, "30000"),
                Err("reward amount is higher than the configured maximum of 10000 tokens".into())
            );

            assert_eq!(state.active_voting_power(time()), 140000);

            // 200 tokens vote for reward of size 1000
            assert_eq!(
                vote_on_proposal(state, voting_time, pr(1), prop_id, true, "1000"),
                Ok(())
            );
            // 400 tokens vote for reward of size 200
            assert_eq!(
                vote_on_proposal(state, voting_time, pr(2), prop_id, true, "200"),
                Ok(())
            );
            // 800 tokens vote for reward of size 500
            assert_eq!(
                vote_on_proposal(state, voting_time, pr(3), prop_id, true, "500"),
                Ok(())
            );

            let proposal = state.proposals.iter().find(|p| p.id == prop_id).unwrap();
            if let Payload::Reward(reward) = &proposal.payload {
                assert_eq!(reward.minted, 48571);
                assert_eq!(proposal.status, Status::Executed);
            } else {
                panic!("unexpected payload")
            };

            assert_eq!(state.active_voting_power(time()), 140000);

            // Case 2: proposal gets rejected
            let prop_id = propose(
                state,
                pr(1),
                "test".into(),
                Payload::Reward(Reward {
                    receiver: pr(111).to_string(),
                    votes: Default::default(),
                    minted: 0,
                }),
                time(),
            )
            .expect("couldn't propose");

            assert_eq!(
                vote_on_proposal(state, voting_time, pr(1), prop_id, true, "30000"),
                Err("reward amount is higher than the configured maximum of 10000 tokens".into())
            );

            // 200 tokens vote for reward of size 1000
            assert_eq!(
                vote_on_proposal(state, voting_time, pr(1), prop_id, true, "1000"),
                Ok(())
            );
            // 400 tokens vote for reward of size 200
            assert_eq!(
                vote_on_proposal(state, voting_time, pr(2), prop_id, true, "200"),
                Ok(())
            );
            // 800 tokens reject
            assert_eq!(
                vote_on_proposal(state, voting_time, pr(3), prop_id, false, ""),
                Ok(())
            );

            let proposal = state.proposals.iter().find(|p| p.id == prop_id).unwrap();
            if let Payload::Reward(reward) = &proposal.payload {
                assert_eq!(reward.minted, 0);
                assert_eq!(proposal.status, Status::Rejected);
            } else {
                panic!("unexpected payload")
            };

            // Case 3: some voters reject
            let prop_id = propose(
                state,
                pr(1),
                "test".into(),
                Payload::Reward(Reward {
                    receiver: pr(111).to_string(),
                    votes: Default::default(),
                    minted: 0,
                }),
                time(),
            )
            .expect("couldn't propose");

            assert_eq!(
                vote_on_proposal(state, voting_time, pr(1), prop_id, true, "30000"),
                Err("reward amount is higher than the configured maximum of 10000 tokens".into())
            );

            // 200 tokens vote for reward of size 1000
            assert_eq!(
                vote_on_proposal(state, voting_time, pr(1), prop_id, true, "1000"),
                Ok(())
            );
            // 400 tokens reject
            assert_eq!(
                vote_on_proposal(state, voting_time, pr(2), prop_id, false, "200"),
                Ok(())
            );
            // 800 tokens vote for reward of size 500
            assert_eq!(
                vote_on_proposal(state, voting_time, pr(3), prop_id, true, "500"),
                Ok(())
            );

            let proposal = state.proposals.iter().find(|p| p.id == prop_id).unwrap();
            if let Payload::Reward(reward) = &proposal.payload {
                assert_eq!(reward.minted, 42857);
                assert_eq!(proposal.status, Status::Executed);
            } else {
                panic!("unexpected payload")
            };

            // Case 4: user votes for themseleves
            let prop_id = propose(
                state,
                pr(2),
                "test".into(),
                Payload::Reward(Reward {
                    receiver: pr(1).to_string(),
                    votes: Default::default(),
                    minted: 0,
                }),
                time(),
            )
            .expect("couldn't propose");

            assert_eq!(
                vote_on_proposal(state, voting_time, pr(1), prop_id, true, "300"),
                Err("reward receivers can not vote".into())
            );
        })
    }
}
