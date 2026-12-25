import {
    CopyToClipboard,
    HeadBar,
    Loading,
    hex,
    ICPAccountBalance,
    tokenBalance,
    icpCode,
    ButtonWithLoading,
    bigScreen,
    USD_PER_XDR,
    ICP_LEDGER_ID,
    icpAccount,
    icrcTransfer,
    parseNumber,
    tokens,
    ICP_DEFAULT_FEE,
    HASH_ITERATIONS,
    hash,
} from "./common";
import * as React from "react";
import { LoginMasks, logout, SeedPhraseForm } from "./logins";
import { Ed25519KeyIdentity } from "@dfinity/identity";
import { Principal } from "@dfinity/principal";
import { CANISTER_ID, MAINNET_MODE } from "./env";
import { User } from "./types";
import { showImportant, showNote } from "./notice";

type Invoice = { paid: boolean; e8s: BigInt; account: number[] };

const coldWalletFunctionalityAvailable = window.ic && window.ic.plug;

export const Welcome = () => {
    const [invoice, setInvoice] = React.useState<Invoice>();
    const [loadingInvoice, setLoadingInvoice] = React.useState(false);
    const [seedPhraseConfirmed, setSeedPhraseConfirmed] = React.useState(false);

    const checkPayment = async () => {
        setLoadingInvoice(true);
        const result = await window.api.call<any>("mint_credits", 0);
        setLoadingInvoice(false);
        if ("Err" in result) {
            await showImportant(result.Err);
            return;
        }
        setInvoice(result.Ok);
    };

    const passwordConfirmationRequired =
        !MAINNET_MODE &&
        !!localStorage.getItem("SEED_PHRASE") &&
        !seedPhraseConfirmed;
    const logOutButton = (
        <button className="right_spaced" onClick={() => logout()}>
            LOGOUT
        </button>
    );

    return (
        <>
            <HeadBar title={"WELCOME!"} shareLink="welcome" />
            <div className="spaced">
                {passwordConfirmationRequired && (
                    <>
                        <h2>New user detected</h2>
                        <p>Please re-enter your password to confirm it.</p>
                        <SeedPhraseForm
                            classNameArg=""
                            confirmationRequired={false}
                            callback={async (password: string) => {
                                const seed = await hash(
                                    password,
                                    HASH_ITERATIONS,
                                );
                                let identity =
                                    Ed25519KeyIdentity.generate(seed);
                                if (
                                    identity.getPrincipal().toString() !=
                                    window.principalId
                                ) {
                                    await showImportant(
                                        "The seed phrase does not match! Please log-out and try again.",
                                    );
                                    return;
                                } else setSeedPhraseConfirmed(true);
                            }}
                        />
                    </>
                )}
                {!passwordConfirmationRequired && (
                    <>
                        {(!invoice || !invoice.paid) && (
                            <div className="bottom_spaced">
                                <h2>New user detected</h2>
                                Your {window.backendCache.config.name}{" "}
                                principal:{" "}
                                <CopyToClipboard
                                    value={window.principalId}
                                    displayMap={(principal) =>
                                        bigScreen()
                                            ? principal
                                            : shortenPrincipal(principal)
                                    }
                                />
                                <h2>JOINING</h2>
                                <p>
                                    To join {window.backendCache.config.name}{" "}
                                    you need "credits". Credits are app-internal
                                    tokens which you spend as a "gas" while
                                    using the app. You can mint credits yourself
                                    or you can use an invite pre-charged with
                                    credits created by another{" "}
                                    {window.backendCache.config.name} user. Ask
                                    around on socials for an invite or keep
                                    reading to get on board faster.
                                </p>
                                <p>
                                    To mint credits, you need to transfer a
                                    small amount of ICP to an account controlled
                                    by the {window.backendCache.config.name}{" "}
                                    canister. You get <code>1000</code> credits
                                    for as little as{" "}
                                    <code>~{USD_PER_XDR} USD</code> (corresponds
                                    to 1{" "}
                                    <a href="https://en.wikipedia.org/wiki/Special_drawing_rights">
                                        XDR
                                    </a>
                                    ). Before you mint credits, make sure you
                                    understand{" "}
                                    <a href="#/whitepaper">
                                        how {window.backendCache.config.name}{" "}
                                        works
                                    </a>
                                    !
                                </p>
                                <p>Ready to mint? Continue below!</p>
                            </div>
                        )}
                        {loadingInvoice && (
                            <div className="text_centered stands_out">
                                Checking the balance...
                                <br />
                                <small>(This can take up to a minute.)</small>
                                <Loading />
                            </div>
                        )}
                        {!loadingInvoice && (
                            <>
                                {!invoice && (
                                    <>
                                        {logOutButton}
                                        <button
                                            className="active vertically_spaced"
                                            onClick={checkPayment}
                                        >
                                            MINT CREDITS
                                        </button>
                                    </>
                                )}
                                {invoice && (
                                    <>
                                        {invoice.paid && (
                                            <div>
                                                <h2>CREDITS MINTED! ✅</h2>
                                                <p>
                                                    You can create a user
                                                    account now.
                                                </p>
                                                <button
                                                    className="active top_spaced"
                                                    onClick={() =>
                                                        (location.href =
                                                            "/#/settings")
                                                    }
                                                >
                                                    CREATE USER
                                                </button>
                                            </div>
                                        )}
                                        {!invoice.paid && (
                                            <>
                                                Please transfer at least&nbsp;
                                                <CopyToClipboard
                                                    testId="invoice-amount"
                                                    value={(
                                                        Number(invoice.e8s) /
                                                        1e8
                                                    ).toString()}
                                                />
                                                &nbsp;ICP to account
                                                <br />
                                                <CopyToClipboard
                                                    value={hex(invoice.account)}
                                                    displayMap={(account) =>
                                                        bigScreen()
                                                            ? account
                                                            : shortenAccount(
                                                                  account,
                                                              )
                                                    }
                                                    testId="account-to-transfer-to"
                                                />{" "}
                                                to mint <code>1000</code>{" "}
                                                credits.
                                                <br />
                                                <br />
                                                If you transfer a larger amount,
                                                the surplus will end up in your
                                                ICP wallet after you have
                                                created the user account.
                                                <br />
                                                <br />
                                                <button
                                                    className="active"
                                                    onClick={checkPayment}
                                                >
                                                    CHECK BALANCE
                                                </button>
                                            </>
                                        )}
                                    </>
                                )}
                            </>
                        )}
                    </>
                )}
            </div>
        </>
    );
};

// The data of a user comes from a single server which could be malicious and show a different address.
// People send their ICP and tokens to these addresses, so we derive them from the login instead.
// They always have to be the same, hence we don't show any address if they aren't.
const ownAddresses = (user: User) => {
    const principal = window.principalId;
    const account = icpAccount(Principal.fromText(principal));
    return user.principal == principal && user.account == account
        ? { principal, account }
        : null;
};

const shortenAccount = (account: string) =>
    `${account.slice(0, 6)}..${account.substr(account.length - 6)}`;

const shortenPrincipal = (principal: string) => {
    const parts = principal.split("-");
    return `${parts[0]}-...-${parts[parts.length - 1]}`;
};

export const Wallet = () => {
    const [user, setUser] = React.useState(window.user);
    const mintCredits = async (credits: number) =>
        await window.api.call("mint_credits", credits);

    let { token_symbol, token_decimals, transaction_fee } =
        window.backendCache.config;

    const addresses = ownAddresses(user);
    if (!addresses)
        return (
            <div className="banner vertically_spaced">
                We received a wrong address for your account, so it's not safe
                to send or receive anything right now. Please reload the page.
                If you still see this message, log out and log in again.
            </div>
        );

    return (
        <>
            <hr />
            {user.cycles <= 200 && (
                <div className="banner bottom_spaced">
                    You are low on credits! Please transfer some ICP to your
                    account displayed below and press the MINT button.
                </div>
            )}
            <div className="column_container">
                <div className="row_container bottom_spaced">
                    <div className="max_width_col">Principal</div>
                    <code>
                        <CopyToClipboard
                            value={addresses.principal}
                            displayMap={(val) =>
                                bigScreen() ? val : val.split("-")[0]
                            }
                        />
                    </code>
                </div>
                <div className="row_container">
                    <div className="max_width_col">ICP Account</div>
                    <code>
                        <CopyToClipboard
                            value={addresses.account}
                            displayMap={(val) => (
                                <a
                                    href={`https://dashboard.internetcomputer.org/account/${val}`}
                                >
                                    {bigScreen() ? val : val.slice(0, 8)}
                                </a>
                            )}
                        />
                    </code>
                </div>
            </div>
            <hr />
            <div className="vcentered">
                <h2 className="max_width_col">ICP</h2>
                {Number(user.treasury_e8s) > 0 && (
                    <ButtonWithLoading
                        label="WITHDRAW REWARDS"
                        onClick={async () => {
                            let result =
                                await window.api.call<any>("withdraw_rewards");
                            if ("Err" in result)
                                await showImportant(result.Err);
                            await window.reloadUser();
                            setUser(window.user);
                        }}
                    />
                )}
                <ButtonWithLoading
                    label="SEND"
                    testId="icp-transfer-button"
                    onClick={async () => {
                        try {
                            const recipient =
                                prompt(
                                    "Enter the recipient principal or ICP account address",
                                )?.trim() || "";
                            if (!recipient) return;
                            if (recipient.length == 64) {
                                const amount = parseNumber(
                                    prompt(
                                        `Enter the amount (fee: ${tokens(
                                            ICP_DEFAULT_FEE,
                                            8,
                                        )} ICP)`,
                                    )?.trim() || "",
                                    8,
                                );
                                if (
                                    !amount ||
                                    !confirm(
                                        `You are transferring\n\n${tokens(
                                            amount,
                                            8,
                                        )} ICP\n\nto\n\n${recipient}`,
                                    )
                                )
                                    return;
                                let response: any =
                                    await window.api.icp_transfer(
                                        recipient,
                                        amount,
                                    );
                                if ("Err" in response) {
                                    console.error(response);
                                    // The ledger returns objects. A text means that we don't know
                                    // the result, so nobody should just repeat the transfer.
                                    await showImportant(
                                        typeof response.Err == "string"
                                            ? response.Err
                                            : "Transfer failed",
                                    );
                                }
                                await window.reloadUser();
                                setUser(window.user);
                                return;
                            }
                            const response = await icrcTransfer(
                                ICP_LEDGER_ID,
                                "ICP",
                                8,
                                ICP_DEFAULT_FEE,
                                recipient,
                            );
                            if (typeof response == "string")
                                await showImportant(
                                    `Transfer failed: ${response}`,
                                );
                            await window.reloadUser();
                            setUser(window.user);
                        } catch (e) {
                            await showImportant(e);
                        }
                    }}
                />
            </div>
            <div className="vcentered">
                <div className="max_width_col">Wallet</div>
                <code data-testid="icp-balance">
                    <ICPAccountBalance
                        heartbeat={new Date()}
                        address={Principal.fromText(user.principal)}
                        units={false}
                        decimals={8}
                    />
                </code>
            </div>
            {Number(user.treasury_e8s) > 0 && (
                <div className="vcentered top_spaced">
                    <div className="max_width_col">Rewards</div>
                    <code className="accent">
                        {icpCode(user.treasury_e8s, 8, false)}
                    </code>
                </div>
            )}
            <hr />
            <div className="vcentered">
                <h2 className="max_width_col">Credits</h2>
                <ButtonWithLoading
                    label="MINT"
                    onClick={async () => {
                        const validOptions = [
                            "0.25",
                            ".25",
                            "0.5",
                            ".5",
                            "0.50",
                            ".50",
                            "1",
                            "2",
                            "3",
                            "4",
                            "5",
                            "6",
                            "7",
                            "8",
                            "9",
                            "10",
                        ];
                        const input =
                            prompt(
                                "Enter credit amount: 0.25, 0.5, or 1-10 (in 1000s)",
                                "1",
                            )?.trim() || "";
                        if (!validOptions.includes(input)) {
                            if (input)
                                showNote("Valid options: 0.25, 0.5, or 1-10");
                            return;
                        }
                        const credits = Math.round(parseFloat(input) * 1000);

                        const invoice_result = await window.api.call<any>(
                            "mint_credits",
                            credits,
                        );
                        if ("Err" in invoice_result) {
                            await showImportant(invoice_result.Err);
                            return;
                        }
                        const { account, e8s, paid } = invoice_result.Ok;
                        // An earlier payment was still waiting, after a transfer without an
                        // answer for example: it was just used. Paying again would buy twice.
                        if (paid) {
                            await window.reloadUser();
                            setUser(window.user);
                            await showImportant(
                                "Your earlier payment was found and converted to credits. Please check your balance before you mint again.",
                                "note",
                            );
                            return;
                        }
                        const userSubaccount = hex(account);
                        const amount = Number(e8s);
                        const response: any = await window.api.icp_transfer(
                            userSubaccount,
                            amount,
                        );
                        if (typeof response.Err == "string") {
                            await showImportant(response.Err);
                            return;
                        }
                        if ("Err" in response) {
                            await showImportant(
                                `Couldn't transfer ICP for minting. Make sure you have at least ${tokens(
                                    amount + ICP_DEFAULT_FEE,
                                    8,
                                )} ICP on your wallet and try again.`,
                            );
                            return;
                        }
                        const result: any = await mintCredits(credits);
                        if ("Err" in result) {
                            await showImportant(result.Err);
                            return;
                        }
                        const invoice = result.Ok;
                        if (invoice.paid) {
                            await window.reloadUser();
                            setUser(window.user);
                        }
                    }}
                />
            </div>
            <div className="vcentered">
                <div className="max_width_col">Available</div>
                <code className="xx_large_text" data-testid="credits-balance">
                    {user.cycles.toLocaleString()}
                </code>
            </div>
            <hr />
            <div className="vcentered">
                <h2 className="max_width_col">{token_symbol}</h2>
                {!user.cold_wallet && coldWalletFunctionalityAvailable && (
                    <ButtonWithLoading
                        classNameArg="fat"
                        onClick={async () => {
                            const actor = await getActor();
                            // Both sides have to agree: first this account, then the wallet.
                            let response: any =
                                await window.api.expect_cold_wallet(
                                    Principal.fromText(
                                        window.ic.plug.principalId,
                                    ),
                                );
                            if (response && "Ok" in response)
                                response = await actor.link_cold_wallet(
                                    window.user.id,
                                );
                            if (!response || "Err" in response) {
                                await showImportant(
                                    response?.Err || "Couldn't link the wallet",
                                );
                                return;
                            }
                            await window.reloadUser();
                            setUser(window.user);
                        }}
                        label="LINK COLD WALLET"
                    />
                )}
                {user.cold_wallet && (
                    <ButtonWithLoading
                        classNameArg="fat"
                        onClick={async () => {
                            if (
                                !confirm(
                                    "Unlinking of the cold wallet leads to the reduction of your voting power. " +
                                        "\n\n" +
                                        "Please confirm the unlinking.",
                                )
                            )
                                return;
                            const response: any =
                                await window.api.unlink_cold_wallet();
                            if (response && "Err" in response) {
                                await showImportant(response.Err);
                                return;
                            }
                            await window.reloadUser();
                            setUser(window.user);
                        }}
                        label="UNLINK COLD WALLET"
                    />
                )}
                <ButtonWithLoading
                    label="SEND"
                    testId="tokens-transfer-button"
                    onClick={async () => {
                        const response = await icrcTransfer(
                            Principal.fromText(CANISTER_ID),
                            token_symbol,
                            token_decimals,
                            transaction_fee,
                        );
                        if (typeof response == "string")
                            await showImportant(`Transfer failed: ${response}`);
                        await window.reloadUser();
                        setUser(window.user);
                    }}
                />
            </div>
            <div className="row_container vcentered">
                <div className="max_width_col">Wallet </div>
                <a
                    data-testid="token-balance"
                    className="xx_large_text"
                    href={`#/transactions/${user.principal}`}
                >
                    {tokenBalance(user.balance)}
                </a>
            </div>
            {user.cold_wallet && (
                <div className="row_container vcentered">
                    <div className="max_width_col">Cold Wallet</div>
                    <a
                        className="xx_large_text"
                        href={`#/transactions/${user.cold_wallet}`}
                    >
                        {tokenBalance(user.cold_balance)}
                    </a>
                </div>
            )}
        </>
    );
};

export const WelcomeInvited = ({}) => (
    <div className="text_centered">
        <h1>Welcome!</h1>
        <p className="larger_text">
            You were invited to {window.backendCache.config.name}!
        </p>
        <p className="large_text">
            Please select an authentication method and create your user account.
        </p>
        <LoginMasks confirmationRequired={true} />
    </div>
);

const getActor = async () => {
    await window.ic.plug.requestConnect({
        host: window.location.origin,
    });
    return await window.ic.plug.createActor({
        canisterId: CANISTER_ID,
        interfaceFactory: ({ IDL }: any) =>
            IDL.Service({
                link_cold_wallet: IDL.Func(
                    [IDL.Nat64],
                    [IDL.Variant({ Ok: IDL.Null, Err: IDL.Text })],
                    [],
                ),
            }),
    });
};
