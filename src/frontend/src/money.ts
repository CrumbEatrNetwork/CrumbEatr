import { Principal } from "@dfinity/principal";
import { getCrc32 } from "@dfinity/principal/lib/esm/utils/getCrc";

// Reading and showing the amounts and addresses of the forms that move ICP, tokens or credits.
// Amounts are whole base units (e8s for ICP) from the moment they are read, so the number that is
// shown is the number that is sent.

const ZERO = BigInt(0);

export type ReadAmount = { amount: bigint } | { problem: string };

// Reads a typed amount: digits with at most one dot. An empty input has no problem to report.
export const readAmount = (text: string, decimals: number): ReadAmount => {
    const input = text.trim();
    if (input == "") return { problem: "" };
    const example = decimals > 0 ? ", like 1.5" : "";
    if (input.includes(","))
        return {
            problem:
                decimals > 0
                    ? `Use a dot for decimals${example}`
                    : "Use digits only",
        };
    if (!/^\d*\.?\d*$/.test(input) || !/\d/.test(input))
        return {
            problem:
                decimals > 0
                    ? `Use digits and a dot only${example}`
                    : "Use digits only",
        };
    const [whole = "", fraction = ""] = input.split(".");
    if (decimals == 0 && input.includes("."))
        return { problem: "Whole numbers only" };
    if (fraction.length > decimals)
        return { problem: `At most ${decimals} decimals` };
    const amount = BigInt((whole || "0") + fraction.padEnd(decimals, "0"));
    if (amount > BigInt(Number.MAX_SAFE_INTEGER))
        return { problem: "This amount is too large" };
    if (amount == ZERO) return { problem: "Enter an amount above zero" };
    return { amount };
};

// Shows base units as a number: thousands in groups, a dot before the decimals and no zeros at
// the end.
export const showAmount = (amount: bigint, decimals: number): string => {
    const negative = amount < ZERO;
    const digits = (negative ? -amount : amount)
        .toString()
        .padStart(decimals + 1, "0");
    const whole = digits
        .slice(0, digits.length - decimals)
        .replace(/\B(?=(\d{3})+(?!\d))/g, ",");
    const fraction =
        decimals > 0 ? digits.slice(-decimals).replace(/0+$/, "") : "";
    return (negative ? "-" : "") + whole + (fraction ? "." + fraction : "");
};

// The same number as it can be typed into an amount field.
export const typedAmount = (amount: bigint, decimals: number): string =>
    showAmount(amount, decimals).replace(/,/g, "");

export type Recipient =
    | { kind: "principal"; principal: Principal; text: string }
    // An ICP account address: 64 hexadecimal characters.
    | { kind: "account"; text: string };

export type ReadRecipient = Recipient | { problem: string };

const LOST = "Nobody owns this address. Anything sent to it is lost.";
const STUCK =
    "This is the app's own address. Nobody can use what is sent to it.";
const APP_OWN =
    "This is the app's own address. ICP sent to it goes to the app's treasury and can't be given back.";

// Reads a typed or pasted address. Both kinds of address carry a checksum, so a typing mistake is
// found here and not after the transfer.
export const readRecipient = (
    input: string,
    // `accounts`: ICP account addresses are accepted too. `own`: the sender's own addresses.
    // `stuck`: principals that can receive but never send. `app`: the app's own principal and
    // ICP account, which keep what they receive.
    options: {
        accounts: boolean;
        own: { principal: string; account?: string };
        stuck?: string[];
        app?: string[];
    },
): ReadRecipient => {
    const text = input.replace(/\s+/g, "").toLowerCase();
    if (text == "") return { problem: "" };

    if (/^[0-9a-f]{64}$/.test(text)) {
        if (!options.accounts)
            return {
                problem:
                    "This is an ICP account address. A principal is needed here.",
            };
        const bytes = new Uint8Array(
            (text.match(/../g) || []).map((byte) => parseInt(byte, 16)),
        );
        const stated =
            ((bytes[0] << 24) |
                (bytes[1] << 16) |
                (bytes[2] << 8) |
                bytes[3]) >>>
            0;
        if (getCrc32(bytes.slice(4).buffer) != stated)
            return {
                problem:
                    "This address has a typing mistake. Check it or paste it again.",
            };
        if (text == options.own.account)
            return { problem: "This is your own address." };
        if (options.app?.includes(text)) return { problem: APP_OWN };
        return { kind: "account", text };
    }

    // Only the characters of a principal: the library would read some other spellings as one, and
    // the form has to show exactly the address it sends to.
    let principal;
    try {
        if (!/^[a-z0-9-]+$/.test(text)) throw new Error("not a principal");
        principal = Principal.fromText(text);
    } catch (_) {
        return {
            problem: options.accounts
                ? "This is not a valid principal or ICP account address."
                : "This is not a valid principal.",
        };
    }
    // The first is the address the token ledger burns at, the second belongs to the network.
    const canonical = principal.toText();
    if (principal.isAnonymous() || canonical == "aaaaa-aa")
        return { problem: LOST };
    if (canonical == options.own.principal)
        return { problem: "This is your own address." };
    if (options.stuck?.includes(canonical)) return { problem: STUCK };
    if (options.app?.includes(canonical)) return { problem: APP_OWN };
    return { kind: "principal", principal, text: canonical };
};

// An address in short pieces, which are easier to compare than one long line.
export const addressGroups = (recipient: Recipient): string[] =>
    recipient.kind == "principal"
        ? recipient.text.split("-")
        : recipient.text.match(/.{4}/g) || [];

export const shortAddress = (recipient: Recipient): string => {
    const groups = addressGroups(recipient);
    return recipient.kind == "principal"
        ? `${groups[0]}-…-${groups[groups.length - 1]}`
        : `${recipient.text.slice(0, 8)}…${recipient.text.slice(-8)}`;
};

// The amounts of credits that can be bought.
export const CREDIT_AMOUNTS = [
    250, 500, 1000, 2000, 3000, 4000, 5000, 6000, 7000, 8000, 9000, 10000,
];

// The price of credits in e8s as the backend computes it for an invoice. Only for showing a price
// before the invoice is there: what is paid is always the invoice's own number.
export const creditPrice = (
    credits: number,
    e8sForOneXdr: bigint,
    surchargePermyriad: bigint,
): bigint => {
    const base = (e8sForOneXdr * BigInt(credits)) / BigInt(1000);
    const surcharge =
        ((credits < 1000 ? e8sForOneXdr : base) * surchargePermyriad) /
        BigInt(10000);
    return base + surcharge;
};
