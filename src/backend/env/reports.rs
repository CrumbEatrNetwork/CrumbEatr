use super::user::UserId;
use super::*;
use serde::{Deserialize, Serialize};

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct Report {
    pub reporter: UserId,
    pub confirmed_by: Vec<UserId>,
    pub rejected_by: Vec<UserId>,
    pub closed: bool,
    pub reason: String,
    #[serde(default)]
    pub timestamp: Time,
}

pub enum ReportState {
    Open,
    Confirmed,
    Rejected,
}

impl Report {
    pub fn rejected(&self) -> bool {
        self.confirmed_by.len() < self.rejected_by.len()
    }

    /// Open reports have no consequences for the reported user, because everyone can create them.
    pub fn recently_confirmed(&self) -> bool {
        self.closed
            && self.confirmed_by.len() > self.rejected_by.len()
            && self.timestamp + CONFIG.user_report_validity_days * DAY >= time()
    }

    pub fn vote(
        &mut self,
        arbiters: usize,
        arbiter: UserId,
        confirmed: bool,
    ) -> Result<ReportState, String> {
        if self.closed {
            return Err("report is already closed".into());
        }
        if arbiter == self.reporter
            || self.confirmed_by.contains(&arbiter)
            || self.rejected_by.contains(&arbiter)
        {
            return Err(
                "you can't vote on this report becasue you created it or voted already".into(),
            );
        }
        if confirmed {
            self.confirmed_by.push(arbiter);
        } else {
            self.rejected_by.push(arbiter);
        }
        let (confirmed, rejected) = (self.confirmed_by.len(), self.rejected_by.len());
        let enough_votes = confirmed.max(rejected) * 100
            >= CONFIG.report_confirmation_percentage as usize * arbiters;
        Ok(
            // A tie decides nothing. It's only possible if there are fewer arbiters than before.
            if enough_votes && confirmed != rejected {
                self.closed = true;
                // The consequences start with the decision.
                self.timestamp = time();
                if self.rejected() {
                    ReportState::Rejected
                } else {
                    ReportState::Confirmed
                }
            } else {
                ReportState::Open
            },
        )
    }
}

pub fn finalize_report(
    state: &mut State,
    report: &Report,
    domain: &str,
    penalty: Credits,
    user_id: UserId,
    subject: String,
) -> Result<(), String> {
    let mut confirmed_user_report = false;
    let (sponsor_id, unit) = if report.confirmed_by.len() > report.rejected_by.len() {
        // penalty for the user
        let user = state.users.get_mut(&user_id).ok_or("no user found")?;
        user.change_rewards(
            -(penalty as i64),
            format!("moderation penalty for {}", subject),
        );
        user.arbiter = false;
        user.dev = false;
        user.active_weeks = 0;
        let unit = penalty.min(user.credits()) / 2;
        state.update_dao_realm_controllers();
        let reporter = state
            .users
            .get_mut(&report.reporter)
            .ok_or("no user found")?;
        reporter.notify(format!(
            "Your report for {} was confirmed by arbiters. Thanks for keeping {} safe and clean!",
            subject, CONFIG.name
        ));
        state
            .credit_transfer(
                user_id,
                report.reporter,
                unit,
                0,
                Destination::Rewards,
                format!("moderation rewards for {}", subject),
                None,
            )
            .map_err(|err| format!("couldn't reward reporter: {}", err))?;
        confirmed_user_report = domain == "misbehaviour";
        state.logger.info(format!(
            "Report of {} was confirmed by `{}%` of arbiters: {}",
            subject,
            CONFIG.report_confirmation_percentage,
            quote(&report.reason, MAX_QUOTED_REASON_LENGTH)
        ));
        (user_id, unit)
    } else {
        // penalty for reporter
        let reporter = state
            .users
            .get_mut(&report.reporter)
            .ok_or("no user found")?;
        reporter.notify(format!(
            "Your report of {} was rejected by arbiters",
            subject
        ));
        let unit = penalty.min(reporter.credits());
        let log = format!("false report penalty for {}", subject);
        reporter.change_rewards(-(penalty as i64), log);
        let reporter_id = reporter.id;
        (reporter_id, unit)
    };
    let arbiters = report
        .confirmed_by
        .iter()
        .chain(report.rejected_by.iter())
        .cloned()
        .collect::<Vec<_>>();
    let arbiter_reward = (unit / arbiters.len() as u64).min(CONFIG.arbiter_moderation_reward);
    let mut total_arbiter_rewards = 0;
    let log = &format!("arbiters moderation rewards for {}", subject);
    for arbiter_id in arbiters.iter() {
        let moderator = state.users.get(arbiter_id).expect("no user found").id;
        state
            .credit_transfer(
                sponsor_id,
                moderator,
                arbiter_reward,
                0,
                Destination::Rewards,
                log,
                None,
            )
            .map_err(|err| format!("couldn't reward arbiters: {}", err))?;
        total_arbiter_rewards += arbiter_reward;
    }
    if unit > total_arbiter_rewards {
        state
            .charge(
                sponsor_id,
                unit.saturating_sub(total_arbiter_rewards),
                format!("moderation penalty for {}", subject),
            )
            .expect("couldn't charge user");
    }
    state.denotify_users(&|u| u.arbiter);
    let user = state.users.get(&user_id).ok_or("no user found")?;
    if confirmed_user_report && user.credits() > 0 {
        state.charge(user_id, user.credits(), "penalty for misbehaviour")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {

    use super::*;
    use crate::{env::tests::*, mutate, STATE};

    #[test]
    fn test_consequences_of_user_reports() {
        STATE.with(|cell| cell.replace(Default::default()));
        mutate(|state| {
            state
                .realms
                .insert(CONFIG.dao_realm.into(), Default::default());
            for i in 0..10 {
                create_user(state, pr(i));
                insert_balance(state, pr(i), 100 * token::base());
            }
            for id in 0..8 {
                state.users.get_mut(&id).unwrap().arbiter = true;
            }
            state.update_dao_realm_controllers();
            let (reporter, target) = (9, 3);
            let user = state.users.get_mut(&target).unwrap();
            user.dev = true;
            user.change_rewards(10 - user.rewards(), "");

            let report = |state: &mut State, reporter: u8, target| {
                state.report(pr(reporter), "misbehaviour".into(), target, "reason".into())
            };
            let vote = |state: &mut State, arbiter, vote| {
                state
                    .vote_on_report(pr(arbiter), "misbehaviour".into(), target, vote)
                    .unwrap()
            };
            let send = |state: &mut State, time| {
                token::transfer(
                    state,
                    time,
                    pr(target as u8),
                    token::TransferArgs {
                        from_subaccount: None,
                        to: account(pr(8)),
                        amount: 1,
                        fee: Some(1),
                        memo: None,
                        created_at_time: None,
                    },
                )
            };
            let status = |state: &State| {
                let user = &state.users[&target];
                let realm = &state.realms[CONFIG.dao_realm];
                (
                    user.arbiter,
                    user.dev,
                    user.controlled_realms.contains(CONFIG.dao_realm),
                    realm.controllers.contains(&target),
                )
            };

            assert_eq!(
                report(state, target as u8, target),
                Err("you cannot report yourself".into())
            );

            // An open report changes nothing, even after the election
            report(state, reporter, target).unwrap();
            assert!(!state.users[&target].frozen());
            assert_eq!(status(state), (true, true, true, true));
            send(state, 1).unwrap();

            // Rejected by two arbiters
            vote(state, 4, false);
            vote(state, 5, false);
            assert!(!state.users[&target].frozen());
            assert_eq!(status(state), (true, true, true, true));
            assert_eq!(state.users[&target].rewards(), 10);
            // The false report costs rewards, but doesn't freeze anything
            let user = &state.users[&(reporter as UserId)];
            assert!(user.rewards() < 0);
            assert!(user.controversial());
            assert!(!user.frozen());
            token::transfer(
                state,
                2,
                pr(reporter),
                token::TransferArgs {
                    from_subaccount: None,
                    to: account(pr(8)),
                    amount: 1,
                    fee: Some(1),
                    memo: None,
                    created_at_time: None,
                },
            )
            .unwrap();

            // Confirmed by two arbiters
            report(state, 8, target).unwrap();
            vote(state, 4, true);
            assert!(!state.users[&target].frozen());
            vote(state, 5, true);
            assert!(state.users[&target].frozen());
            assert_eq!(status(state), (false, false, false, false));
            assert_eq!(state.users[&target].credits(), 0);
            assert!(send(state, 3).is_err());
            // Nobody can end this with another report
            assert!(report(state, 8, target).is_err());
            assert!(state.users[&target].frozen());
            assert!(send(state, 4).is_err());

            // Founders always control the DAO realm
            assert_eq!(
                state.realms[CONFIG.dao_realm].controllers,
                vec![0, 1, 2, 4, 5, 6, 7].into_iter().collect()
            );
            for id in [0, 2] {
                state.users.get_mut(&id).unwrap().arbiter = false;
                assert!(report(state, 8, id).is_err());
            }
            state.update_dao_realm_controllers();
            assert_eq!(
                state.realms[CONFIG.dao_realm].controllers,
                vec![0, 1, 2, 4, 5, 6, 7].into_iter().collect()
            );
        })
    }

    #[test]
    fn test_ties_decide_nothing() {
        let mut report = Report::default();
        assert!(matches!(report.vote(10, 1, true), Ok(ReportState::Open)));
        // There are only 5 arbiters left, so one vote would be enough
        assert!(matches!(report.vote(5, 2, false), Ok(ReportState::Open)));
        assert!(!report.closed);
        assert!(!report.recently_confirmed());
        assert!(matches!(
            report.vote(5, 3, true),
            Ok(ReportState::Confirmed)
        ));
        assert!(report.recently_confirmed());
    }

    #[test]
    fn test_reporting() {
        STATE.with(|cell| {
            cell.replace(Default::default());
            let state = &mut *cell.borrow_mut();

            // Create dummy user to take ID 0 (protected from reports)
            create_user(state, pr(99));

            let p = pr(0);
            let u1 = create_user(state, p);
            let user = state.users.get_mut(&u1).unwrap();
            user.change_rewards(100, "");

            assert_eq!(user.notifications.len(), 1);
            assert_eq!(user.credits(), 1000);
            assert_eq!(user.rewards(), 100);

            for i in 1..20 {
                let id = create_user(state, pr(i as u8));
                let user = state.users.get_mut(&id).unwrap();
                user.arbiter = true;
            }

            let reporter = pr(7);
            let user = state.principal_to_user_mut(reporter).unwrap();
            user.change_credits(1000, CreditsDelta::Plus, "").unwrap();

            let post_id =
                Post::create(state, "bad post".to_string(), &[], p, 0, None, None, None).unwrap();

            let user = state.users.get(&u1).unwrap();
            assert_eq!(user.credits(), 1000 - CONFIG.post_cost);

            let p = Post::get(state, &post_id).unwrap();
            assert!(p.report.is_none());

            assert_eq!(user.credits(), 1000 - CONFIG.post_cost);
            // The reporter can only be a user with at least one post.
            let _ = Post::create(
                state,
                "some post".to_string(),
                &[],
                pr(7),
                0,
                None,
                None,
                None,
            );

            assert_eq!(
                state.report(reporter, "post".into(), post_id, String::new()),
                Err("no reports with low token balance".into())
            );

            state.minting_mode = true;
            token::mint(state, account(reporter), CONFIG.transaction_fee * 1000);
            state.minting_mode = false;
            let reporter_user = state.principal_to_user_mut(reporter).unwrap();
            assert_eq!(reporter_user.balance, CONFIG.transaction_fee * 1000);

            // report should work becasue the user needs 500 credits
            let reporter_user = state.principal_to_user_mut(reporter).unwrap();
            assert_eq!(reporter_user.credits(), 1998);
            reporter_user
                .change_credits(1998, CreditsDelta::Minus, "")
                .unwrap();
            assert_eq!(reporter_user.credits(), 0);
            assert_eq!(
                state.report(reporter, "post".into(), post_id, String::new()),
                Err("at least 100 credits needed for this report".into())
            );
            let p = Post::get(state, &post_id).unwrap();
            assert!(&p.report.is_none());

            let reporter_user = state.principal_to_user_mut(reporter).unwrap();
            reporter_user
                .change_credits(1000, CreditsDelta::Plus, "")
                .unwrap();
            assert_eq!(reporter_user.credits(), 1000);
            state
                .report(reporter, "post".into(), post_id, String::new())
                .unwrap();

            // nothing happens to the author until the report is confirmed
            let post_author = state.principal_to_user_mut(pr(0)).unwrap();
            assert!(!post_author.post_reports.contains_key(&post_id));
            assert!(!post_author.controversial());

            // make sure the reporter is correct
            let p = Post::get(state, &post_id).unwrap();
            let report = &p.report.clone().unwrap();
            assert!(report.reporter == state.principal_to_user(reporter).unwrap().id);

            // Another user cannot overwrite the report
            state.minting_mode = true;
            token::mint(state, account(pr(8)), CONFIG.transaction_fee * 1000);
            state.minting_mode = false;
            assert_eq!(
                state.report(pr(8), "post".into(), post_id, String::new()),
                Err("this post is already reported".into())
            );
            // the reporter is still the same
            assert!(report.reporter == state.principal_to_user(reporter).unwrap().id);

            // arbiter 3 confirmed the report
            state
                .vote_on_report(pr(3), "post".into(), post_id, true)
                .unwrap();
            let p = Post::get(state, &post_id).unwrap();
            let report = &p.report.clone().unwrap();
            assert_eq!(report.confirmed_by.len(), 1);
            assert_eq!(report.rejected_by.len(), 0);
            // repeated confirmation is a noop
            assert!(state
                .vote_on_report(pr(3), "post".into(), post_id, true)
                .is_err());
            let p = Post::get(state, &post_id).unwrap();
            let report = &p.report.clone().unwrap();
            assert_eq!(report.confirmed_by.len(), 1);
            assert!(!report.closed);

            // arbiter 6 rejected the report
            state
                .vote_on_report(pr(6), "post".into(), post_id, false)
                .unwrap();
            let p = Post::get(state, &post_id).unwrap();
            let report = &p.report.clone().unwrap();
            assert_eq!(report.confirmed_by.len(), 1);
            assert_eq!(report.rejected_by.len(), 1);
            assert!(!report.closed);

            // make sure post still exists
            assert_eq!(&p.body, "bad post");

            // arbiters 12 & 13 confirmed too
            state
                .vote_on_report(pr(12), "post".into(), post_id, true)
                .unwrap();
            let p = Post::get(state, &post_id).unwrap();
            let report = &p.report.clone().unwrap();
            assert_eq!(report.confirmed_by.len(), 2);
            assert_eq!(report.rejected_by.len(), 1);

            // arbiter has no karma to reward
            assert_eq!(state.principal_to_user(pr(3)).unwrap().rewards(), 0);

            state
                .vote_on_report(pr(13), "post".into(), post_id, true)
                .unwrap();
            let p = Post::get(state, &post_id).unwrap();
            let report = &p.report.clone().unwrap();
            assert_eq!(report.confirmed_by.len(), 3);
            assert_eq!(report.rejected_by.len(), 1);

            // make sure the report is closed and post deleted
            assert!(report.closed);
            assert_eq!(&p.body, "");
            let post_author = state.principal_to_user_mut(pr(0)).unwrap();
            assert!(post_author.post_reports.contains_key(&post_id));
            assert!(post_author.controversial());

            // deleted posts can't be reported
            assert_eq!(
                state.report(reporter, "post".into(), post_id, String::new()),
                Err("post deleted".into())
            );

            let user = state.users.get(&u1).unwrap();
            assert_eq!(
                user.credits(),
                1000 - CONFIG.reporting_penalty_post - CONFIG.post_cost
            );
            assert_eq!(user.rewards(), -100);

            let reporter = state.principal_to_user(reporter).unwrap();
            assert_eq!(
                reporter.rewards() as Credits,
                CONFIG.reporting_penalty_post / 2
            );
            // arbiters rewarded too
            assert_eq!(
                state.principal_to_user(pr(3)).unwrap().rewards() as Credits,
                CONFIG.arbiter_moderation_reward
            );
            assert_eq!(
                state.principal_to_user(pr(6)).unwrap().rewards() as Credits,
                CONFIG.arbiter_moderation_reward
            );
            assert_eq!(
                state.principal_to_user(pr(12)).unwrap().rewards() as Credits,
                CONFIG.arbiter_moderation_reward
            );
        });

        // REJECTION TEST

        mutate(|state| {
            let p = pr(100);
            let u = create_user(state, p);
            let user = state.users.get_mut(&u).unwrap();
            user.change_rewards(100, "");

            let post_id =
                Post::create(state, "good post".to_string(), &[], p, 0, None, None, None).unwrap();

            let user = state.users.get(&u).unwrap();
            assert_eq!(user.credits(), 1000 - CONFIG.post_cost);

            let reporter = pr(7);
            state
                .report(reporter, "post".into(), post_id, String::new())
                .unwrap();
            // set credits to 1777
            let reporter_user = state.principal_to_user_mut(reporter).unwrap();
            reporter_user
                .change_credits(1777 - reporter_user.credits(), CreditsDelta::Plus, "")
                .unwrap();
            assert_eq!(reporter_user.credits(), 1777);
            assert_eq!(reporter_user.rewards(), 100);

            state
                .vote_on_report(pr(6), "post".into(), post_id, false)
                .unwrap();
            let p = Post::get(state, &post_id).unwrap();
            let report = &p.report.clone().unwrap();
            assert_eq!(report.confirmed_by.len(), 0);
            assert_eq!(report.rejected_by.len(), 1);
            assert!(!report.closed);
            assert_eq!(&p.body, "good post");

            state
                .vote_on_report(pr(9), "post".into(), post_id, false)
                .unwrap();

            let post_author = state.principal_to_user_mut(pr(100)).unwrap();
            assert!(!post_author.controversial());

            let p = Post::get(state, &post_id).unwrap();
            let report = &p.report.clone().unwrap();
            assert_eq!(report.confirmed_by.len(), 0);
            assert_eq!(report.rejected_by.len(), 2);

            state
                .vote_on_report(pr(10), "post".into(), post_id, false)
                .unwrap();

            let p = Post::get(state, &post_id).unwrap();
            let report = &p.report.clone().unwrap();
            assert_eq!(report.confirmed_by.len(), 0);
            assert_eq!(report.rejected_by.len(), 3);
            assert!(report.closed);

            // report removed from the post
            let post_author = state.principal_to_user_mut(pr(100)).unwrap();
            assert!(!post_author.post_reports.contains_key(&post_id));

            // karma and credits stay untouched
            let user = state.users.get(&u).unwrap();
            assert_eq!(user.credits(), 1000 - CONFIG.post_cost);
            assert_eq!(user.rewards(), 100);

            // reported got penalized
            let reporter = state.principal_to_user(reporter).unwrap();
            let unit = CONFIG.reporting_penalty_post / 2;
            assert_eq!(reporter.credits(), 1777 - 2 * unit);

            assert_eq!(
                state.principal_to_user(pr(9)).unwrap().rewards() as Credits,
                CONFIG.arbiter_moderation_reward
            );
            // he voted twice
            assert_eq!(
                state.principal_to_user(pr(6)).unwrap().rewards() as Credits,
                CONFIG.arbiter_moderation_reward * 2
            );
        })
    }
}
