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

#[derive(CandidType, Deserialize)]
struct IcpXdrConversionRate {
    xdr_permyriad_per_icp: u64,
}

#[derive(CandidType, Deserialize)]
struct IcpXdrConversionRateCertifiedResponse {
    data: IcpXdrConversionRate,
}

/// The price follows the exchange rate, so it can increase between the quote and the payment. Without
/// a tolerance, we would reject some payments with exactly the amount we have asked for.
const PRICE_TOLERANCE_PERCENT: u64 = 5;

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
    /// The number of purchased credits. Zero for the payments received by older versions.
    #[serde(default)]
    pub credits: u64,
}

impl Invoice {
    /// Returns the surcharge we get with the given balance or `None` if it's not enough to pay the
    /// invoice. The base costs are always covered, only the surcharge can be smaller than planned.
    fn payable_surcharge(&self, balance_e8s: u64) -> Option<u64> {
        let minimum = self.e8s - self.e8s * PRICE_TOLERANCE_PERCENT / 100;
        if balance_e8s < minimum.max(self.base_e8s) {
            return None;
        }
        Some(balance_e8s.min(self.e8s) - self.base_e8s)
    }
}

/// Payments that were not converted to credits yet. Unpaid invoices are never stored, so nobody can
/// fill up the memory by requesting them.
#[derive(Deserialize, Default, Serialize)]
pub struct Invoices {
    invoices: HashMap<Principal, Invoice>,
}

impl Invoices {
    /// Removes unpaid invoices left by older versions. Paid ones stay until they are redeemed.
    pub fn clean_up(&mut self) {
        self.invoices.retain(|_, invoice| invoice.paid)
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
            credits,
        };
        Ok(invoice)
    }

    /// Returns the payment that wasn't converted to credits yet.
    pub fn unredeemed(&self, invoice_id: &Principal) -> Option<&Invoice> {
        self.invoices.get(invoice_id).filter(|invoice| invoice.paid)
    }

    pub fn close(&mut self, invoice_id: &Principal) {
        self.invoices.remove(invoice_id);
    }

    /// Checks if the requested amount of credits was paid for. If so, the payment is moved to the
    /// treasury and stored until it's redeemed. Otherwise, returns an unpaid invoice.
    ///
    /// Must not run twice at the same time for the same principal: both runs would see the same
    /// payment.
    pub async fn outstanding(
        invoice_id: &Principal,
        credits: u64,
        e8s_for_one_xdr: u64,
    ) -> Result<Invoice, String> {
        if let Some(invoice) = read(|state| state.accounting.unredeemed(invoice_id).cloned()) {
            return Ok(invoice);
        }

        read(|state| state.accepts_new_calls())?;

        // credits == 0 means "just get/create invoice for 1000 credits"
        let effective_credits = if credits == 0 { 1000 } else { credits };
        let mut invoice = Self::create(*invoice_id, e8s_for_one_xdr, effective_credits)?;
        let balance = account_balance(invoice.account).await?;

        // Don't error on low balance - just return unpaid invoice
        // Frontend will show payment instructions
        let Some(surcharge_e8s) = invoice.payable_surcharge(balance.e8s()) else {
            return Ok(invoice);
        };
        let total_costs = Tokens::from_e8s(invoice.e8s);
        let base_costs = Tokens::from_e8s(invoice.base_e8s);

        // Transfer base to treasury
        transfer(
            main_account(),
            base_costs,
            Memo(999),
            Some(invoice.sub_account),
        )
        .await?;

        invoice.paid = true;
        invoice.paid_e8s = base_costs.e8s();
        mutate(|state| {
            state
                .accounting
                .invoices
                .insert(*invoice_id, invoice.clone())
        });

        // Transfer surcharge to ALPS
        if surcharge_e8s > fee().e8s() {
            if let Ok(alps_principal) = Principal::from_text(ALPS_CANISTER_ID) {
                let alps_account = AccountIdentifier::new(&alps_principal, &DEFAULT_SUBACCOUNT);
                let surcharge = Tokens::from_e8s(surcharge_e8s);
                let sub_account = invoice.sub_account;
                spawn(async move {
                    if let Err(err) =
                        transfer(alps_account, surcharge, Memo(1000), Some(sub_account)).await
                    {
                        mutate(|state| {
                            state.logger.error(format!(
                                "The surcharge of a credit purchase wasn't transferred: {}",
                                err
                            ))
                        });
                    }
                });
            }
        }

        // If after minting we still have some balance, move it to user's wallet.
        let rest = Tokens::from_e8s(
            balance
                .e8s()
                .saturating_sub(total_costs.e8s().saturating_add(fee().e8s())),
        );
        if rest > fee() {
            let future = transfer(
                AccountIdentifier::new(invoice_id, &DEFAULT_SUBACCOUNT),
                rest,
                Memo(999),
                Some(invoice.sub_account),
            );
            spawn(async {
                if let Err(err) = future.await {
                    mutate(|state| {
                        state.logger.error(format!(
                            "The rest of a payment for credits wasn't returned: {}",
                            err
                        ))
                    });
                }
            });
        }

        Ok(invoice)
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

/// Sends ICP from the treasury to the cycles minting canister. The cycles arrive only after the
/// cycles minting canister was notified about the payment with `convert_to_cycles`.
pub async fn pay_for_cycles(canister_id: &Principal, xdrs: u64) -> Result<BlockIndex, String> {
    let e8s = xdrs * get_xdr_in_e8s().await?;
    transfer(
        AccountIdentifier::new(
            &MAINNET_CYCLES_MINTING_CANISTER_ID,
            &principal_to_subaccount(canister_id),
        ),
        Tokens::from_e8s(e8s),
        Memo(0x50555054),
        None,
    )
    .await
}

pub async fn convert_to_cycles(
    canister_id: Principal,
    block_index: BlockIndex,
) -> Result<u128, String> {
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
    .map_err(|err| {
        format!(
            "couldn't notify the CMC canister about the payment in block {}: {:?}",
            block_index, err
        )
    })?;
    result.map_err(|err| {
        format!(
            "CMC notification about the payment in block {} failed: {:?}",
            block_index, err
        )
    })
}

pub fn principal_to_subaccount(principal_id: &Principal) -> Subaccount {
    let mut subaccount = [0; std::mem::size_of::<Subaccount>()];
    let principal_id = principal_id.as_slice();
    subaccount[0] = principal_id.len() as u8;
    subaccount[1..1 + principal_id.len()].copy_from_slice(principal_id);
    Subaccount(subaccount)
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    /// Stores a payment that wasn't converted to credits yet, like `outstanding` does after it
    /// found the ICP on the ledger.
    pub fn store_payment(
        invoices: &mut Invoices,
        principal: Principal,
        credits: u64,
        base_e8s: u64,
        paid_e8s: u64,
    ) {
        invoices.invoices.insert(
            principal,
            Invoice {
                e8s: base_e8s + base_e8s / 5,
                base_e8s,
                paid_e8s,
                paid: true,
                time: 0,
                sub_account: DEFAULT_SUBACCOUNT,
                account: AccountIdentifier::new(&principal, &DEFAULT_SUBACCOUNT),
                credits,
            },
        );
    }

    #[test]
    fn test_only_paid_invoices_are_kept() {
        let user = Principal::from_slice(&[1]);
        let invoice = |paid| Invoice {
            e8s: 2,
            base_e8s: 1,
            paid_e8s: 1,
            paid,
            time: 0,
            sub_account: DEFAULT_SUBACCOUNT,
            account: AccountIdentifier::new(&user, &DEFAULT_SUBACCOUNT),
            credits: 1000,
        };
        let mut invoices = Invoices::default();
        assert!(invoices.unredeemed(&user).is_none());

        invoices.invoices.insert(user, invoice(false));
        assert!(invoices.unredeemed(&user).is_none());
        invoices.clean_up();
        assert!(invoices.invoices.is_empty());

        invoices.invoices.insert(user, invoice(true));
        invoices.clean_up();
        assert_eq!(invoices.unredeemed(&user).unwrap().credits, 1000);
        invoices.close(&user);
        assert!(invoices.unredeemed(&user).is_none());
    }

    #[test]
    fn test_price_tolerance() {
        let invoice = |base_e8s, e8s| Invoice {
            e8s,
            base_e8s,
            paid_e8s: 0,
            paid: false,
            time: 0,
            sub_account: DEFAULT_SUBACCOUNT,
            account: AccountIdentifier::new(&Principal::from_slice(&[1]), &DEFAULT_SUBACCOUNT),
            credits: 1000,
        };
        let quote = invoice(100_000_000, 118_940_000);
        assert_eq!(quote.payable_surcharge(0), None);
        assert_eq!(quote.payable_surcharge(118_940_000), Some(18_940_000));
        // Surpluses are returned
        assert_eq!(quote.payable_surcharge(900_000_000), Some(18_940_000));
        // Someone paid the quote, but then the price increased by 5%
        let new_price = invoice(105_000_000, 124_887_000);
        assert_eq!(new_price.payable_surcharge(118_940_000), Some(13_940_000));
        // 10% are too much
        let new_price = invoice(110_000_000, 130_834_000);
        assert_eq!(new_price.payable_surcharge(118_940_000), None);
        // Without a surcharge, the treasury would have to pay for the difference
        let without_surcharge = invoice(100, 100);
        assert_eq!(without_surcharge.payable_surcharge(99), None);
        assert_eq!(without_surcharge.payable_surcharge(100), Some(0));
    }

    #[test]
    fn test_invoices_of_older_versions() {
        #[derive(Serialize)]
        struct OldInvoice {
            e8s: u64,
            base_e8s: u64,
            paid_e8s: u64,
            paid: bool,
            time: u64,
            sub_account: Subaccount,
            account: AccountIdentifier,
        }
        let bytes = serde_cbor::to_vec(&OldInvoice {
            e8s: 2,
            base_e8s: 1,
            paid_e8s: 1,
            paid: true,
            time: 3,
            sub_account: DEFAULT_SUBACCOUNT,
            account: AccountIdentifier::new(&Principal::from_slice(&[1]), &DEFAULT_SUBACCOUNT),
        })
        .unwrap();
        let invoice: Invoice = serde_cbor::from_slice(&bytes).unwrap();
        assert!(invoice.paid);
        assert_eq!(invoice.paid_e8s, 1);
        assert_eq!(invoice.credits, 0);
    }
}
