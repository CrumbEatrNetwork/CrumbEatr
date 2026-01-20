use candid::{CandidType, Principal};
use ic_cdk::{
    api::{id, time},
    spawn,
};
use ic_ledger_types::{
    AccountBalanceArgs, AccountIdentifier, BlockIndex, Memo, Subaccount, Tokens, TransferArgs,
    TransferResult, DEFAULT_FEE, DEFAULT_SUBACCOUNT, MAINNET_CYCLES_MINTING_CANISTER_ID,
    MAINNET_LEDGER_CANISTER_ID,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

use crate::{mutate, read};

use super::canisters::{call_canister, ALPS_CANISTER_ID};
use super::config::CONFIG;

const INVOICE_MAX_AGE_HOURS: u64 = 24 * super::HOUR;

#[derive(CandidType, Deserialize)]
struct IcpXdrConversionRate {
    xdr_permyriad_per_icp: u64,
}

#[derive(CandidType, Deserialize)]
struct IcpXdrConversionRateCertifiedResponse {
    data: IcpXdrConversionRate,
}

#[derive(Clone, Deserialize, Serialize)]
pub struct Invoice {
    pub e8s: u64,
    #[serde(default)]
    pub base_e8s: u64,
    pub paid_e8s: u64,
    pub paid: bool,
    time: u64,
    sub_account: Subaccount,
    pub account: AccountIdentifier,
}

#[derive(Deserialize, Default, Serialize)]
pub struct Invoices {
    invoices: HashMap<Principal, Invoice>,
}

impl Invoices {
    pub fn clean_up(&mut self) {
        self.invoices
            .retain(|_, invoice| time() - invoice.time < INVOICE_MAX_AGE_HOURS)
    }

    fn create(
        invoice_id: Principal,
        e8s_for_one_xdr: u64,
        credits: u64,
    ) -> Result<Invoice, String> {
        if e8s_for_one_xdr == 0 {
            return Err("wrong ICP/XDR ratio".into());
        }
        // Base cost: credits/1000 XDR worth of ICP
        let base_e8s = e8s_for_one_xdr * credits / 1000;

        // Surcharge: flat ~$0.25 for small purchases, percentage for larger
        let surcharge_e8s = if credits < 1000 {
            e8s_for_one_xdr * CONFIG.alps_surcharge_permyriad / 10000
        } else {
            base_e8s * CONFIG.alps_surcharge_permyriad / 10000
        };

        let time = time();
        let sub_account = principal_to_subaccount(&invoice_id);
        let account = AccountIdentifier::new(&id(), &sub_account);
        let invoice = Invoice {
            paid: false,
            e8s: base_e8s + surcharge_e8s,
            base_e8s,
            paid_e8s: 0,
            time,
            account,
            sub_account,
        };
        Ok(invoice)
    }

    pub fn close(&mut self, invoice_id: &Principal) {
        self.invoices.remove(invoice_id);
    }

    pub async fn outstanding(
        invoice_id: &Principal,
        credits: u64,
        e8s_for_one_xdr: u64,
    ) -> Result<Invoice, String> {
        // credits == 0 means "just get/create invoice for 1000 credits"
        let effective_credits = if credits == 0 { 1000 } else { credits };
        let expected_base_e8s = e8s_for_one_xdr * effective_credits / 1000;

        let invoice = match read(|state| state.accounting.invoices.get(invoice_id).cloned()) {
            Some(existing) => {
                // If unpaid invoice doesn't match requested credits, replace it
                if !existing.paid && existing.base_e8s != expected_base_e8s {
                    let invoice = Self::create(*invoice_id, e8s_for_one_xdr, effective_credits)?;
                    mutate(|state| {
                        state
                            .accounting
                            .invoices
                            .insert(*invoice_id, invoice.clone());
                    });
                    invoice
                } else {
                    existing
                }
            }
            None => {
                let invoice = Self::create(*invoice_id, e8s_for_one_xdr, effective_credits)?;
                mutate(|state| {
                    state
                        .accounting
                        .invoices
                        .insert(*invoice_id, invoice.clone());
                });
                invoice
            }
        };
        if invoice.paid {
            return Ok(invoice);
        }
        let balance = account_balance(invoice.account).await?;

        let total_costs = Tokens::from_e8s(invoice.e8s);
        let base_costs = Tokens::from_e8s(invoice.base_e8s);
        let surcharge_e8s = total_costs.e8s().saturating_sub(base_costs.e8s());

        if balance >= total_costs {
            // Transfer base to treasury
            transfer(
                main_account(),
                base_costs,
                Memo(999),
                Some(invoice.sub_account),
            )
            .await?;

            // Transfer surcharge to ALPS
            if surcharge_e8s > fee().e8s() {
                if let Ok(alps_principal) = Principal::from_text(ALPS_CANISTER_ID) {
                    let alps_account = AccountIdentifier::new(&alps_principal, &DEFAULT_SUBACCOUNT);
                    let surcharge = Tokens::from_e8s(surcharge_e8s);
                    let sub_account = invoice.sub_account;
                    spawn(async move {
                        let _ =
                            transfer(alps_account, surcharge, Memo(1000), Some(sub_account)).await;
                    });
                }
            }

            // If after minting we still have some balance, move it to user's wallet.
            let rest = Tokens::from_e8s(
                balance.e8s().saturating_sub(
                    total_costs
                        .e8s()
                        .checked_add(fee().e8s())
                        .ok_or("wrong costs")?,
                ),
            );
            if rest > fee() {
                let future = transfer(
                    AccountIdentifier::new(invoice_id, &DEFAULT_SUBACCOUNT),
                    rest,
                    Memo(999),
                    Some(invoice.sub_account),
                );
                spawn(async {
                    let _ = future.await;
                });
            }
            mutate(|state| {
                if let Some(invoice) = state.accounting.invoices.get_mut(invoice_id) {
                    invoice.paid = true;
                    invoice.paid_e8s = base_costs.e8s();
                }
            });
        }
        // Don't error on low balance - just return unpaid invoice
        // Frontend will show payment instructions
        read(|state| state.accounting.invoices.get(invoice_id).cloned())
            .ok_or("no invoice found".into())
    }
}

pub fn fee() -> Tokens {
    DEFAULT_FEE
}

pub fn main_account() -> AccountIdentifier {
    AccountIdentifier::new(&id(), &DEFAULT_SUBACCOUNT)
}

pub const USER_ICP_SUBACCOUNT: [u8; 32] = [1; 32];

pub async fn transfer(
    to: AccountIdentifier,
    amount: Tokens,
    memo: Memo,
    sub_account: Option<Subaccount>,
) -> Result<BlockIndex, String> {
    if amount < DEFAULT_FEE {
        return Err("can't transfer amounts smaller than the fee".into());
    }
    let (result,): (TransferResult,) = call_canister(
        MAINNET_LEDGER_CANISTER_ID,
        "transfer",
        (TransferArgs {
            created_at_time: None,
            memo,
            amount: amount - DEFAULT_FEE,
            fee: DEFAULT_FEE,
            to,
            from_subaccount: sub_account,
        },),
    )
    .await
    .map_err(|err| format!("call to ledger failed: {:?}", err))?;
    result.map_err(|err| {
        format!(
            "transfer of `{}` ICP from `{}` failed: {:?}",
            amount,
            AccountIdentifier::new(&id(), &sub_account.unwrap_or(DEFAULT_SUBACCOUNT)),
            err
        )
    })
}

pub async fn account_balance(account: AccountIdentifier) -> Result<Tokens, String> {
    let (balance,): (Tokens,) = call_canister(
        MAINNET_LEDGER_CANISTER_ID,
        "account_balance",
        (AccountBalanceArgs { account },),
    )
    .await
    .map_err(|err| format!("couldn't check balance: {:?}", err))?;
    Ok(balance)
}

pub async fn get_xdr_in_e8s() -> Result<u64, String> {
    #[cfg(feature = "dev")]
    {
        // Return a hardcoded XDR rate for local development
        // This matches the rate used in tests: 3095_0000 e8s per XDR
        Ok(3095_0000)
    }
    #[cfg(not(feature = "dev"))]
    {
        let (IcpXdrConversionRateCertifiedResponse {
            data: IcpXdrConversionRate {
                xdr_permyriad_per_icp,
            },
        },) = call_canister(
            MAINNET_CYCLES_MINTING_CANISTER_ID,
            "get_icp_xdr_conversion_rate",
            (),
        )
        .await
        .map_err(|err| format!("couldn't get ICP/XDR ratio: {:?}", err))?;
        Ok((100_000_000.0 / xdr_permyriad_per_icp as f64) as u64 * 10_000)
    }
}

pub async fn topup_with_icp(canister_id: &Principal, xdrs: u64) -> Result<u128, String> {
    let e8s = xdrs * get_xdr_in_e8s().await?;
    let block_index = transfer(
        AccountIdentifier::new(
            &MAINNET_CYCLES_MINTING_CANISTER_ID,
            &principal_to_subaccount(canister_id),
        ),
        Tokens::from_e8s(e8s),
        Memo(0x50555054),
        None,
    )
    .await?;
    notify(*canister_id, block_index).await
}

async fn notify(canister_id: Principal, block_index: u64) -> Result<u128, String> {
    #[derive(CandidType)]
    struct NotifyTopUpArg {
        block_index: u64,
        canister_id: Principal,
    }

    #[derive(CandidType, Debug, Deserialize)]
    pub enum NotifyError {
        Refunded {
            reason: String,
            block_index: Option<u64>,
        },
        InvalidTransaction(String),
        TransactionTooOld(u64),
        Processing,
        Other {
            error_code: u64,
            error_message: String,
        },
    }

    let (result,): (Result<u128, NotifyError>,) = call_canister(
        MAINNET_CYCLES_MINTING_CANISTER_ID,
        "notify_top_up",
        (NotifyTopUpArg {
            canister_id,
            block_index,
        },),
    )
    .await
    .map_err(|err| format!("couldn't notify the CMC canister: {:?}", err))?;
    result.map_err(|err| format!("CMC notification failed: {:?}", err))
}

pub fn principal_to_subaccount(principal_id: &Principal) -> Subaccount {
    let mut subaccount = [0; std::mem::size_of::<Subaccount>()];
    let principal_id = principal_id.as_slice();
    subaccount[0] = principal_id.len() as u8;
    subaccount[1..1 + principal_id.len()].copy_from_slice(principal_id);
    Subaccount(subaccount)
}
