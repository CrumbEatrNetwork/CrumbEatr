# $name

$name aims to serve as a public good, providing decentralized and censorship-resistant services for content publishing and communication.
It operates on the public computing infrastructure powered by the [Internet Computer](https://internetcomputer.org).

## Key Points

- $name combines features of forums and blogs.
- $name is tokenized and is owned and governed by its token holders.
- $name is completely ad-free and generates revenue.
- $name uses its revenue to reward content producers, token holders (pro-rata) and to cover storage and compute costs.

## Usage Costs

Each interaction with other users on $name consumes credits.
All payments are directed to [$name's Treasury](https://dashboard.internetcomputer.org/account/1a20a18f4ea185b85cc9bcf11f16e77ab9f69e0ecda51bf8d7e14e6eaf627d2e) which holds the revenue.
Below is a breakdown of costs.

| Function                     |                 credits 🔥 | Comments                                                                                                   |
| :--------------------------- | -------------------------: | :--------------------------------------------------------------------------------------------------------- |
| New post or comment          |               `$post_cost` |                                                                                                            |
| Hashtags                     |         `T * followers(T)` | Each unique hashtag `T` is charged with the number of credits corresponding to the number of its followers |
| On-chain pictures            |           `B * $blob_cost` | For `B` pictures in a post or comment                                                                      |
| External pictures            | `E * $external_image_cost` | For `E` pictures from other websites in a post or comment, except for `tenor.com`                          |
| Poll                         |               `$poll_cost` | For adding a poll to a post or comment                                                                     |
| Reacting with ❤️ , 👍, 😢    |                        `3` | Gives `2` reward points, burns the rest as a fee.                                                          |
| Reacting with 🔥, 😂, 🛸, 💯 |                       `12` | Gives `10` rewards points, burns the rest as a fee.                                                        |
| Reacting with ⭐️, ♾️        |                       `23` | Gives `20` reward points, burns the rest as a fee.                                                         |
| Reacting with 👎             |                       `15` | Burns `15` credits of the downvoter. Reduces the post's heat score, affecting its visibility in feeds.     |
| New realm creation           |              `$realm_cost` | Burns `$realm_cost` credits                                                                                |

Notes:

1. Each response to a post increases the author's rewards by `$response_reward`.
2. Inactive users' credits decrease by `$inactivity_penalty` per week after `$inactivity_duration_weeks` weeks of inactivity.
3. Users with negative reward balances don't participate in reward distributions or minting.
4. To curb the inorganic behaviour, $name automatically charges excess fees for all posts above `$max_posts_per_day`  per rolling 24h interval and for all comments above  `$max_comments_per_hour` per hour. The fee is computed by multiplying `$excess_penalty` with the number of excessive items. If the excessive items contain images, the computed excess fee is additionally charged per image.

## New Accounts

Creating an account requires an [Internet Identity](https://internetcomputer.org/internet-identity) and either an invite or a payment.

Users with at least `$min_credits_for_inviting` credits can create up to `$max_invites_per_week` invites per week.
An invite contains credits for the new user.
If nobody uses it within `$invite_expiration_days` days, the credits are returned.

To make farming with many accounts unattractive, the following holds during the first `$probation_days` days of every account:

- it can't send credits or tokens, tip others or create invites;
- it doesn't receive minted tokens, and its rewards to others don't lead to new tokens.

## Rewards and Revenue Distribution

- During positive interactions, users can receive rewards from other users.
- Rewards are converted to ICP and distributed to users every Friday.
- Earned rewards points are converted to ICP at the ratio `$credits_per_xdr` rewards / `$usd_per_xdr` USD.
- Additionally, users owning tokens and being active within the last `$voting_power_activity_weeks` weeks receive a share of $name's revenue proportionate to their token holdings.

## Arbiters

Arbiters represent the union of top `$arbiter_percentage%` of users with the highest $`$token_symbol`  balance, active during the last  `$min_arbiter_activity_weeks` consecutive weeks and possessing accounts older than `$min_arbiter_account_age_weeks` weeks.
They are considered trusted community members, authorized to carry out moderating actions and propose upgrades.

## Realms

Realms are sub-communities centered around specific topics.
Each realm can establish its terms and conditions, breaching which can lead to:

- Flagging of the user's post to arbiters.
- Moving the post from a realm by the realm controller, incurring penalties.

Upon joining a realm, users implicitly agree to its terms and conditions.

Currently, `$realm_revenue_percentage%` of revenue generated inside the realm is shared with its controllers.

## Content and Behavior Policy

Decentralization does not equate to lawlessness!
Content and behavior permitted on $name aligns with community-approved moderation guidelines.
Content and behavior not permitted on $name falls into one of the following categories:

- Content and behavior that jeopardize $name as a public service (e.g., those illegal in many jurisdictions).
- Content or behavior detrimental to the community, sustainability, or decentralization of $name.
- Content created with malicious intent, such as gaming the $name system.
- Content and behavior that violate realm-specific rules.

This policy is intentionally broad and necessitates social consensus among arbiters.

**Posts contravening this policy are subject to moderation.**

## Moderation

Moderation on $name is decentralized; anyone can initiate it, and arbiters can execute it.
Whenever a post or user is reported, all arbiters receive notifications and are expected to validate or dismiss the report.
Once `$report_confirmation_percentage%` of arbiters concur on the report's validity, it is closed.
For confirmed reports:

- The violating user loses `$reporting_penalty_post` rewards and as many credits (post report) or `$reporting_penalty_misbehaviour` rewards and all credits (user report).
- The violating user can't transfer tokens or become an arbiter and doesn't receive minted tokens or revenue for `$user_report_validity_days` days.
- The reporter receives half of this penalty as rewards.

If arbiters dismiss the report, the reporter loses the same number of rewards and credits: `$reporting_penalty_post` (post report) or `$reporting_penalty_misbehaviour` (user report).
In both cases, participating arbiters share rewards from the penalty fee, capped at `$arbiter_moderation_reward`.

## Governance

$name is governed via proposals.
There are proposals for upgrading the main smart contract, minting new tokens for funding & rewards, and transferring ICP out of the treasury for off-chain activities of the DAO.

The voting power consists of the tokens of all registered users who were active within the last `$voting_power_activity_weeks` weeks or voted on the proposal.

- A proposal succeeds as soon as `$proposal_approval_threshold%` of the voting power approve it, but not within the first `$proposal_min_voting_hours` hours. Everyone needs a chance to notice it.
- A proposal fails as soon as `(100 - $proposal_approval_threshold)%` of the voting power reject it.
- If none of this happens, the voting ends after `$proposal_voting_period_days` days. The proposal succeeds then if `$proposal_approval_threshold%` of all votes approve it and if the approving votes represent at least `$proposal_quorum%` of the voting power. Otherwise, it expires without any consequences.

To prevent low-quality proposals, a proposal rejected with an adopted/rejected ratio under `$proposal_controversy_threashold%` incurs a loss of `$proposal_rejection_penalty` rewards and credits for the proposer.

A single proposal can transfer at most `$proposal_max_icp` ICP out of the treasury, and only one proposal of this kind can be open at the same time.

The $$token_symbol tokens of everyone who voted on a pending proposal are locked and cannot be transferred until it gets adopted, rejected, or cancelled.

## Tokenomics

The utility of the `$token_symbol` token is the $name governance and a share in $name's revenue.
$name has a maximal supply of `$maximum_supply` tokens.

### Supply Increase

New tokens can only be mined by users or minted via minting proposals.
Once the maximal supply is reached, both the weekly minting and minting proposals will be suspended.

### Supply Decrease

When a `$token_symbol` transfer transaction gets executed, the fee of `$fee` gets burned.
Once the maximal supply is reached, it can go below the maximum again after enough fees are burned via transfer transactions.
In this case, the minting will be activated again.
This will make the supply keep an equilibrium around the maximal supply.

### Distribution of minted tokens

All eligible users receive newly minted `$token_symbol` tokens on a weekly basis.
Eligible are users with accounts older than `$probation_days` days, without negative rewards and without reports confirmed within the last `$user_report_validity_days` days.
The amount of minted tokens is computed according to the following algorithm:

1. For every user `U` who rewarded others, determine the maximal amount of donatable tokens capped by `U`'s `$token_symbol` balance divided by the minting ratio `R` (see below).
2. Compute the maximum amount of tokens assignable from `U` to a single rewarded user by dividing `U`'s mintable tokens by `$active_user_share_for_minting_promille%` of all active users of the last week.
3. Mint new tokens to users (rewarded by `U`) capped by the amount computed in the previous step and weighted by their share of received rewards and an additional factor `F` which depends on the receiver's `$token_symbol` balance:

| Receiver's $token_symbol balance | `F`    |
| -------------------------------- | ------ |
| Below `100`                      | `1.2`  |
| Below `250`                      | `1.15` |
| Below `500`                      | `1.1`  |
| Above `500`                      | `1`    |

The minting ratio `R` is algorithmically computed by $name.
It starts at `1:1` and remains at this level until `10%` of supply is minted.
Then the ratio decreases to `2:1` for the next `10%`, further decreasing to `4:1`, and so on.
Hence, the last `10%` of the supply will be minted at a ratio of `512:1`.

### Team Tokens

`20%` of tokens are allocated to the first two users forming an informal bootstrapping team before the tokenization:

- `15%` to @Y (developer),
- `5%` to @Blueshirtguy (growth & marketing).

Tokens are minted weekly, with each user receiving an amount equal to `1%` of the current supply if and only if one of the following conditions are met:

- Their individual share is below `8%` of minted supply.
- `2/3` of the total supply has been minted.

Vesting tokens:

- @Blueshirtguy: `$vesting_tokens_b`
- @Y: `$vesting_tokens_y`

## Autonomy

$name is designed for full autonomy, guided by decentralization.
It autonomously creates new storage canisters when space runs out.
$name tops up canisters with low credits using ICP from the Treasury.
The [dashboard](/#/dashboard) provides information on system status and past events.

## Code and Bug Bounty

$name's [code](https://github.com/CrumbEatrNetwork/CrumbEatr) is open source, under GPL license.

$name's DAO has a bug bounty program with classifications and rewards in `$token_symbol`.

| SEV | DESCRIPTION                                                                                                                           | BOUNTY |
| :-: | ------------------------------------------------------------------------------------------------------------------------------------- | -----: |
|  0  | Bugs enabling unsanctioned state mutations affecting assets like credits, rewards, tokens, Treasury, or critically endangering $name. |  `500` |
|  1  | Bugs enabling unsanctioned state mutations affecting data, with moderate impact on decentralization or autonomy.                      |  `200` |
|  2  | Bugs enabling unsanctioned state mutations without substantial impact on $name.                                                       |   `50` |

Report bugs to arbiters immediately if they fall under any of these categories.
