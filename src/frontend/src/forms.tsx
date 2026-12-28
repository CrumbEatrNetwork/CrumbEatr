import * as React from "react";
import { createRoot, Root } from "react-dom/client";
import { Principal } from "@dfinity/principal";
import { IcrcTransferResult, UNCLEAR_RESULT } from "./api";
import {
    CopyToClipboard,
    hex,
    ICP_DEFAULT_FEE,
    ICP_LEDGER_ID,
    icpAccount,
    Loading,
} from "./common";
import { CANISTER_ID } from "./env";
import { showImportant } from "./notice";
import {
    addressGroups,
    CREDIT_AMOUNTS,
    creditPrice,
    readAmount,
    readRecipient,
    Recipient,
    shortAddress,
    showAmount,
    typedAmount,
} from "./money";

// The forms that move ICP, tokens or credits. Each one has two steps: everything is entered and
// checked in the first, the second shows what exactly is going to happen, and only its button
// sends anything. The result is shown in the form as well. One form is open at a time, in a layer
// of its own above the page, and all texts are shown as plain text.

// For this long the button that sends can't be pressed after it appeared.
const GUARD_MS = 400;
const ZERO = BigInt(0);
const ICP_FEE = BigInt(ICP_DEFAULT_FEE);

type OpenForm = {
    id: number;
    render: (close: (value?: any) => void) => React.ReactNode;
    close: (value?: any) => void;
};

let current: OpenForm | null = null;
let nextId = 1;
let root: Root | null = null;
const listeners = new Set<() => void>();

const emit = () => listeners.forEach((listener) => listener());
const subscribe = (listener: () => void) => {
    listeners.add(listener);
    return () => {
        listeners.delete(listener);
    };
};

const NOT_SHOWN =
    "This form couldn't be shown. Nothing was sent. Please reload the page.";

// A form that can't be drawn is closed: nothing is ever sent without it.
class Boundary extends React.Component<
    { children: React.ReactNode },
    { failed: boolean }
> {
    override state = { failed: false };

    static getDerivedStateFromError() {
        return { failed: true };
    }

    override componentDidCatch() {
        current?.close();
        showImportant(NOT_SHOWN);
    }

    override render() {
        return this.state.failed ? null : this.props.children;
    }
}

const Layer = () => {
    const form = React.useSyncExternalStore(subscribe, () => current);
    if (!form) return null;
    return <Boundary key={form.id}>{form.render(form.close)}</Boundary>;
};

// Opens a form. The promise resolves when the form is closed, with the value it was closed with.
function openForm<T>(
    render: (close: (value?: T) => void) => React.ReactNode,
): Promise<T | undefined> {
    return new Promise((resolve) => {
        try {
            if (current) {
                resolve(undefined);
                return;
            }
            if (!root) {
                const element = document.createElement("div");
                element.id = "forms";
                document.body.appendChild(element);
                root = createRoot(element);
                root.render(<Layer />);
            }
            const id = nextId++;
            current = {
                id,
                render,
                close: (value?: T) => {
                    if (current?.id != id) return;
                    current = null;
                    emit();
                    resolve(value);
                },
            };
            emit();
        } catch (error) {
            console.error(error);
            current = null;
            showImportant(NOT_SHOWN);
            resolve(undefined);
        }
    });
}

// What is shown after something was sent must not wait for a balance that doesn't load.
const LOAD_LIMIT_MS = 8000;
function withLimit<T>(work: Promise<T>): Promise<T | null> {
    return Promise.race([
        work.catch((error) => {
            console.error(error);
            return null;
        }),
        new Promise<null>((resolve) =>
            setTimeout(resolve, LOAD_LIMIT_MS, null),
        ),
    ]);
}

const useReady = (key: unknown) => {
    const [ready, setReady] = React.useState(false);
    React.useEffect(() => {
        setReady(false);
        const timer = setTimeout(() => setReady(true), GUARD_MS);
        return () => clearTimeout(timer);
    }, [key]);
    return ready;
};

const Shell = ({
    title,
    step,
    centered,
    onLeave,
    children,
}: {
    title: string;
    step?: string;
    centered?: boolean;
    // Called for Escape and when another page is opened. Not set while something is being sent.
    onLeave?: () => void;
    children: React.ReactNode;
}) => {
    const box = React.useRef<HTMLDivElement>(null);
    const leave = React.useRef(onLeave);
    leave.current = onLeave;

    React.useEffect(() => {
        const before = document.activeElement as HTMLElement | null;
        before?.blur?.();
        return () => {
            if (before && document.contains(before)) before.focus?.();
        };
    }, []);

    React.useEffect(() => {
        const onKey = (event: KeyboardEvent) => {
            // A message of the app is open above the form: the keys are for the message.
            if (document.querySelector('[data-testid="notice-backdrop"]'))
                return;
            if (event.key == "Escape") {
                event.preventDefault();
                leave.current?.();
            } else if (event.key == "Tab" && box.current) {
                // The form's fields and buttons are the only things to reach while it is open.
                const nodes = Array.from(
                    box.current.querySelectorAll<HTMLElement>(
                        "button:not([disabled]), input, textarea",
                    ),
                );
                const active = document.activeElement as HTMLElement | null;
                const index = active ? nodes.indexOf(active) : -1;
                if (nodes.length == 0) event.preventDefault();
                else if (
                    index < 0 ||
                    (!event.shiftKey && index == nodes.length - 1)
                ) {
                    event.preventDefault();
                    nodes[0].focus();
                } else if (event.shiftKey && index == 0) {
                    event.preventDefault();
                    nodes[nodes.length - 1].focus();
                }
            }
        };
        const onPage = () => leave.current?.();
        window.addEventListener("keydown", onKey, true);
        window.addEventListener("hashchange", onPage);
        return () => {
            window.removeEventListener("keydown", onKey, true);
            window.removeEventListener("hashchange", onPage);
        };
    }, []);

    // Keeps the form in the part of the screen which the keyboard of a phone leaves free.
    const [view, setView] = React.useState<{ height: number; top: number }>();
    React.useEffect(() => {
        const viewport = window.visualViewport;
        if (!viewport) return;
        const update = () =>
            setView({ height: viewport.height, top: viewport.offsetTop });
        update();
        viewport.addEventListener("resize", update);
        viewport.addEventListener("scroll", update);
        return () => {
            viewport.removeEventListener("resize", update);
            viewport.removeEventListener("scroll", update);
        };
    }, []);

    return (
        <div
            className="form_backdrop"
            data-testid="form-backdrop"
            style={view ? { height: view.height, top: view.top } : undefined}
        >
            <div
                ref={box}
                className={`notice form_card ${centered ? "form_centered" : ""}`}
                role="dialog"
                aria-modal="true"
                aria-label={title}
                data-testid="form"
            >
                {!centered && (
                    <div className="form_title">
                        <span data-testid="form-title">{title}</span>
                        {step && <span className="form_step">{step}</span>}
                    </div>
                )}
                {children}
            </div>
        </div>
    );
};

const Row = ({
    label,
    value,
    strong,
    bad,
    testId,
}: {
    label: string;
    value: string;
    strong?: boolean;
    bad?: boolean;
    testId?: string;
}) => (
    <div className={`form_row ${strong ? "form_row_strong" : ""}`}>
        <span className="form_row_label">{label}</span>
        <span className={bad ? "form_bad" : ""} data-testid={testId}>
            {value}
        </span>
    </div>
);

type ResultKind = "done" | "refused" | "unknown";

const TAGS: { [kind in ResultKind]: [string, string] } = {
    done: ["notice_done", "DONE"],
    refused: ["notice_error", "ERROR"],
    unknown: ["notice_note", "NOTE"],
};

// The last view of a form: what happened.
const ResultView = ({
    kind,
    headline,
    text,
    rows,
    buttons,
}: {
    kind: ResultKind;
    headline: string;
    text?: string;
    rows?: [string, string][];
    buttons: React.ReactNode;
}) => (
    <div data-testid="form-result" data-result={kind}>
        <div className={`notice_label ${TAGS[kind][0]}`}>{TAGS[kind][1]}</div>
        <div className="form_big" data-testid="form-headline">
            {headline}
        </div>
        {text && (
            <div className="form_text" dir="auto" data-testid="form-text">
                {text}
            </div>
        )}
        {rows && rows.length > 0 && (
            <div className="form_rows">
                {rows.map(([label, value]) => (
                    <Row key={label} label={label} value={value} />
                ))}
            </div>
        )}
        <div className="form_buttons">{buttons}</div>
    </div>
);

const Working = ({ text }: { text: string }) => (
    <div className="form_working" role="status" data-testid="form-working">
        <div>{text}</div>
        <Loading />
        <div className="form_hint">Please keep this page open.</div>
    </div>
);

// The first button of a result gets the focus, so that Enter closes it.
const useFocusOnResult = (shown: boolean) => {
    const button = React.useRef<HTMLButtonElement>(null);
    React.useEffect(() => {
        if (shown) button.current?.focus();
    }, [shown]);
    return button;
};

export type Outcome =
    | { result: "done" }
    // The ledger or the backend said no: nothing was moved.
    | { result: "refused"; message: string }
    // No answer came back: nobody knows whether something was moved.
    | { result: "unknown" }
    // The ledger didn't accept the creation time of the transfer, because the clock of this
    // device is off. Nothing was moved.
    | { result: "stamp" };

const refused = (message: string): Outcome => ({ result: "refused", message });

// What a transfer form needs to know about the thing it sends.
type SendSpec = {
    // SEND ICP
    title: string;
    // SEND
    verb: string;
    symbol: string;
    // The word for exactly one of it, if it differs: "credit".
    one?: string;
    decimals: number;
    // Paid on top of the amount.
    fee: bigint;
    feeLabel: string;
    // "your wallet", for the sentences about what leaves it.
    wallet: string;
    // A recipient that is given, or an address that has to be entered.
    to:
        | { name: string }
        | {
              accounts: boolean;
              own: { principal: string; account?: string };
              stuck?: string[];
              app?: string[];
          };
    minimum?: bigint;
    // The balance as far as the page knows it already, and a way to load it. `null`: unknown.
    balanceNow?: bigint;
    balance: () => Promise<bigint | null>;
    // A ledger transfer carries its creation time: the ledger then recognizes a second sending of
    // the same transfer, so trying again after a missing answer can't pay twice.
    stamped: boolean;
    send: (
        to: Recipient | null,
        amount: bigint,
        stamp: bigint | undefined,
    ) => Promise<Outcome>;
};

// What the form was closed with: something was sent, maybe sent, or nothing happened.
export type Closed = "done" | "unknown" | undefined;

const capital = (text: string) => text.charAt(0).toUpperCase() + text.slice(1);

const Send = ({
    spec,
    close,
}: {
    spec: SendSpec;
    close: (value?: Closed) => void;
}) => {
    const { symbol, decimals, fee } = spec;
    const show = (amount: bigint) =>
        `${showAmount(amount, decimals)} ${
            spec.one && decimals == 0 && amount == BigInt(1) ? spec.one : symbol
        }`;
    const given = "name" in spec.to ? spec.to.name : null;

    const [address, setAddress] = React.useState("");
    const [touched, setTouched] = React.useState(false);
    const [amountText, setAmountText] = React.useState("");
    // `undefined`: still loading. `null`: couldn't be loaded.
    const [balance, setBalance] = React.useState<bigint | null | undefined>(
        spec.balanceNow,
    );
    const [stage, setStage] = React.useState<
        "fill" | "check" | "sending" | "result"
    >("fill");
    // What is going to be sent: fixed when the first step is left.
    const [plan, setPlan] = React.useState<{
        to: Recipient | null;
        amount: bigint;
    }>();
    const [result, setResult] = React.useState<
        | { kind: "done"; balance: bigint | null }
        | { kind: "refused"; message: string }
        // `reason`: what the ledger said to a second try, which doesn't tell about the first.
        | { kind: "unknown"; retry: boolean; reason?: string }
    >();
    const stamp = React.useRef<bigint | undefined>(undefined);
    const busy = React.useRef(false);
    const addressField = React.useRef<HTMLTextAreaElement>(null);
    const amountField = React.useRef<HTMLInputElement>(null);
    const ready = useReady(stage);
    const resultButton = useFocusOnResult(stage == "result");
    // The buttons of a result are not hit by the second tap of a double tap.
    const settled = (action: () => void) => () => {
        if (ready) action();
    };

    const loadBalance = () => withLimit(spec.balance());

    React.useEffect(() => {
        (addressField.current || amountField.current)?.focus();
        loadBalance().then(setBalance);
    }, []);

    const recipient =
        "name" in spec.to ? null : readRecipient(address, spec.to);
    const read = readAmount(amountText, decimals);
    const most = balance == null ? null : balance - fee;
    let amountProblem = "problem" in read ? read.problem : "";
    if ("amount" in read) {
        if (spec.minimum && read.amount < spec.minimum)
            amountProblem = `The smallest amount is ${show(spec.minimum)}`;
        else if (most != null && read.amount > most)
            amountProblem =
                most > ZERO
                    ? `More than you have. The most you can send is ${show(most)}`
                    : `You don't have enough ${symbol} for this`;
    }
    const addressProblem =
        recipient && "problem" in recipient ? recipient.problem : "";
    const valid =
        "amount" in read &&
        !amountProblem &&
        (recipient == null || "kind" in recipient);

    const submit = async (retry: boolean) => {
        if (busy.current || !plan) return;
        busy.current = true;
        setStage("sending");
        let outcome: Outcome;
        try {
            if (!retry)
                stamp.current = spec.stamped
                    ? BigInt(Date.now()) * BigInt(1000000)
                    : undefined;
            outcome = await spec.send(plan.to, plan.amount, stamp.current);
            if (outcome.result == "stamp" && !retry) {
                // The ledger answered, so nothing was sent: once more without the time.
                stamp.current = undefined;
                outcome = await spec.send(plan.to, plan.amount, undefined);
                if (outcome.result == "stamp")
                    outcome = refused("The ledger refused the transfer.");
            }
        } catch (error) {
            console.error(error);
            outcome = { result: "unknown" };
        }
        if (outcome.result == "done")
            setResult({ kind: "done", balance: await loadBalance() });
        else if (outcome.result == "refused" && !retry)
            setResult({ kind: "refused", message: outcome.message });
        else {
            // A refused time on a second try says nothing about the first one, and now it is
            // too late to find out by sending again.
            if (outcome.result == "stamp") stamp.current = undefined;
            // Any other refusal of a second try doesn't either: only the ledger's "I have this
            // one already" does. So it stays open whether the first try went through.
            setResult({
                kind: "unknown",
                retry: stamp.current !== undefined,
                reason:
                    outcome.result == "refused" ? outcome.message : undefined,
            });
        }
        busy.current = false;
        setStage("result");
    };

    const continueToCheck = () => {
        if (!("amount" in read) || amountProblem) return;
        if (recipient != null && !("kind" in recipient)) return;
        setPlan({ to: recipient, amount: read.amount });
        setStage("check");
    };

    if (stage == "fill")
        return (
            <Shell title={spec.title} step="1 OF 2" onLeave={() => close()}>
                {given != null && (
                    <>
                        <div className="form_label">To</div>
                        <div className="form_given" data-testid="form-to">
                            {given}
                        </div>
                    </>
                )}
                {given == null && "accounts" in spec.to && (
                    <>
                        <label className="form_label" htmlFor="form_recipient">
                            To (
                            {spec.to.accounts
                                ? "principal or ICP account address"
                                : "principal"}
                            )
                        </label>
                        <textarea
                            id="form_recipient"
                            ref={addressField}
                            className={`form_input form_address ${
                                touched && addressProblem
                                    ? "form_input_bad"
                                    : ""
                            }`}
                            rows={spec.to.accounts ? 3 : 2}
                            value={address}
                            autoCapitalize="off"
                            autoCorrect="off"
                            autoComplete="off"
                            spellCheck={false}
                            data-testid="form-recipient"
                            onChange={(event) => setAddress(event.target.value)}
                            onPaste={() => setTouched(true)}
                            onBlur={() => setTouched(true)}
                        />
                        <div
                            className={`form_hint ${
                                recipient && "kind" in recipient
                                    ? "form_good"
                                    : touched && addressProblem
                                      ? "form_bad"
                                      : ""
                            }`}
                            data-testid="form-recipient-hint"
                        >
                            {recipient && "kind" in recipient
                                ? recipient.kind == "account"
                                    ? "ICP account address"
                                    : "Principal"
                                : touched && addressProblem
                                  ? addressProblem
                                  : " "}
                        </div>
                    </>
                )}
                <label className="form_label" htmlFor="form_amount">
                    Amount
                </label>
                <div
                    className={`form_input form_amount ${
                        amountProblem ? "form_input_bad" : ""
                    }`}
                >
                    <input
                        id="form_amount"
                        ref={amountField}
                        type="text"
                        inputMode={decimals > 0 ? "decimal" : "numeric"}
                        autoComplete="off"
                        autoCorrect="off"
                        spellCheck={false}
                        value={amountText}
                        data-testid="form-amount"
                        onChange={(event) => setAmountText(event.target.value)}
                        onKeyDown={(event) => {
                            if (event.key != "Enter" || !valid) return;
                            event.preventDefault();
                            continueToCheck();
                        }}
                    />
                    <span className="form_unit">{symbol}</span>
                    {most != null && most > ZERO && (
                        <button
                            className="form_max"
                            data-testid="form-max"
                            onClick={() =>
                                setAmountText(typedAmount(most, decimals))
                            }
                        >
                            MAX
                        </button>
                    )}
                </div>
                <div
                    className={`form_hint ${amountProblem ? "form_bad" : ""}`}
                    data-testid="form-amount-hint"
                >
                    {amountProblem ||
                        (balance === undefined
                            ? "Loading your balance…"
                            : balance === null
                              ? "Your balance couldn't be loaded."
                              : `You have ${show(balance)}`)}
                </div>
                <div className="form_rows">
                    <Row label={spec.feeLabel} value={show(fee)} />
                </div>
                <div className="form_buttons">
                    <button data-testid="form-cancel" onClick={() => close()}>
                        CANCEL
                    </button>
                    <button
                        className="active"
                        disabled={!valid}
                        data-off={!valid}
                        data-testid="form-continue"
                        onClick={continueToCheck}
                    >
                        CONTINUE
                    </button>
                </div>
            </Shell>
        );

    if (!plan) return null;
    const toText = plan.to ? shortAddress(plan.to) : given || "";

    if (stage == "check") {
        const groups = plan.to ? addressGroups(plan.to) : [];
        const marked = plan.to?.kind == "account" ? 2 : 1;
        const total = plan.amount + fee;
        return (
            <Shell
                title={spec.title}
                step="2 OF 2 · CHECK"
                onLeave={() => close()}
            >
                <div className="form_label">You are sending</div>
                <div className="form_big" data-testid="form-check-amount">
                    {show(plan.amount)}
                </div>
                {plan.to ? (
                    <>
                        <div className="form_label">
                            {plan.to.kind == "account"
                                ? "To this ICP account address"
                                : "To this principal"}
                        </div>
                        <div
                            className="form_groups"
                            data-testid="form-check-address"
                            data-address={plan.to.text}
                        >
                            {groups.map((group, i) => (
                                <span
                                    key={i}
                                    className={
                                        i < marked ||
                                        i >= groups.length - marked
                                            ? "form_mark"
                                            : ""
                                    }
                                >
                                    {group}
                                </span>
                            ))}
                        </div>
                        <div className="form_hint">
                            Compare the marked start and end with the address
                            you were given.
                        </div>
                    </>
                ) : (
                    <>
                        <div className="form_label">To</div>
                        <div className="form_given" data-testid="form-to">
                            {given}
                        </div>
                    </>
                )}
                <div className="form_rows">
                    <Row label={spec.feeLabel} value={show(fee)} />
                    <Row
                        label={`Leaves ${spec.wallet}`}
                        value={show(total)}
                        strong={true}
                        testId="form-check-total"
                    />
                    {balance != null && (
                        <Row
                            label="Left after"
                            value={show(balance - total)}
                            testId="form-check-after"
                        />
                    )}
                </div>
                <div className="form_hint">This can't be undone.</div>
                <div className="form_buttons">
                    <button
                        data-testid="form-back"
                        onClick={() => setStage("fill")}
                    >
                        BACK
                    </button>
                    <button
                        className="active"
                        disabled={!ready}
                        data-testid="form-confirm"
                        onClick={() => submit(false)}
                    >
                        {spec.verb} {show(plan.amount)}
                    </button>
                </div>
            </Shell>
        );
    }

    if (stage == "sending" || !result)
        return (
            <Shell title={spec.title} centered={true}>
                <Working text={`Sending ${show(plan.amount)}…`} />
            </Shell>
        );

    if (result.kind == "done")
        return (
            <Shell
                title={spec.title}
                centered={true}
                onLeave={() => close("done")}
            >
                <ResultView
                    kind="done"
                    headline={`${show(plan.amount)} sent`}
                    text={`to ${toText}`}
                    rows={
                        result.balance != null
                            ? [["Left now", show(result.balance)]]
                            : []
                    }
                    buttons={
                        <button
                            ref={resultButton}
                            className="active"
                            data-testid="form-close"
                            onClick={settled(() => close("done"))}
                        >
                            OK
                        </button>
                    }
                />
            </Shell>
        );

    if (result.kind == "refused")
        return (
            <Shell title={spec.title} centered={true} onLeave={() => close()}>
                <ResultView
                    kind="refused"
                    headline="Not sent"
                    text={`${capital(result.message)}\n\nNothing left ${spec.wallet}.`}
                    buttons={
                        <>
                            <button
                                data-testid="form-back"
                                onClick={settled(() => setStage("fill"))}
                            >
                                BACK
                            </button>
                            <button
                                ref={resultButton}
                                className="active"
                                data-testid="form-close"
                                onClick={settled(() => close())}
                            >
                                CLOSE
                            </button>
                        </>
                    }
                />
            </Shell>
        );

    return (
        <Shell
            title={spec.title}
            centered={true}
            onLeave={() => close("unknown")}
        >
            <ResultView
                kind="unknown"
                headline={result.reason ? "Not confirmed" : "No answer"}
                text={
                    (result.reason
                        ? `The first try got no answer, and the next one was refused: ${result.reason}\n\nSo this may or may not have been sent.`
                        : "No answer came back, so this may or may not have been sent.") +
                    "\n\n" +
                    (result.retry
                        ? "Trying again is safe: it can't be sent twice." +
                          (result.reason
                              ? ` You can also check what is left in ${spec.wallet}.`
                              : "")
                        : `Please check what is left in ${spec.wallet} before you send it again.`)
                }
                buttons={
                    <>
                        <button
                            ref={result.retry ? undefined : resultButton}
                            data-testid="form-close"
                            onClick={settled(() => close("unknown"))}
                        >
                            CLOSE
                        </button>
                        {result.retry && (
                            <button
                                ref={resultButton}
                                className="active"
                                data-testid="form-retry"
                                onClick={settled(() => submit(true))}
                            >
                                TRY AGAIN
                            </button>
                        )}
                    </>
                }
            />
        </Shell>
    );
};

// The answer of the ICP ledger to a transfer to an account address.
const icpOutcome = (response: any): Outcome => {
    if (response && typeof response == "object" && "Ok" in response)
        return { result: "done" };
    const error = response?.Err;
    if (typeof error == "string")
        return error == UNCLEAR_RESULT ? { result: "unknown" } : refused(error);
    if (!error || typeof error != "object") return { result: "unknown" };
    switch (Object.keys(error)[0]) {
        // The ledger has this very transfer already.
        case "TxDuplicate":
            return { result: "done" };
        case "TxTooOld":
        case "TxCreatedInFuture":
            return { result: "stamp" };
        case "InsufficientFunds":
            return refused("Not enough ICP in your wallet.");
        case "BadFee":
            return refused(
                "The network fee has changed. Please reload the page and try again.",
            );
        default:
            return refused("The ICP ledger refused the transfer.");
    }
};

// The answer of a token ledger.
const tokenOutcome = (
    response: IcrcTransferResult,
    symbol: string,
): Outcome => {
    if (response.sent) return { result: "done" };
    switch (response.error) {
        case "":
            return { result: "unknown" };
        case "Duplicate":
            return { result: "done" };
        case "TooOld":
        case "CreatedInFuture":
            return { result: "stamp" };
        case "InsufficientFunds":
            return refused(`Not enough ${symbol} in your wallet.`);
        case "TemporarilyUnavailable":
            return refused(
                "Too many transfers in a short time. Please wait a minute and try again.",
            );
        case "BadFee":
            return refused(
                "The fee has changed. Please reload the page and try again.",
            );
        default:
            return refused(response.message);
    }
};

// The answer of our backend.
const callOutcome = (response: any): Outcome => {
    if (!response || typeof response != "object") return { result: "unknown" };
    if ("Err" in response)
        return response.Err == UNCLEAR_RESULT
            ? { result: "unknown" }
            : refused(String(response.Err));
    return { result: "done" };
};

const icpBalance = async (account: string) => {
    const e8s = BigInt((await window.api.icp_account_balance(account)) as any);
    return e8s < ZERO ? null : e8s;
};

// The app's principal and its main ICP account. ICP sent to them becomes the app's treasury.
const appAddresses = (): string[] => {
    try {
        const app = Principal.fromText(CANISTER_ID);
        return [app.toText(), icpAccount(app)];
    } catch (_) {
        return [];
    }
};

export const sendIcp = (own: { principal: string; account: string }) =>
    openForm<Closed>((close) => (
        <Send
            close={close}
            spec={{
                title: "SEND ICP",
                verb: "SEND",
                symbol: "ICP",
                decimals: 8,
                fee: ICP_FEE,
                feeLabel: "Network fee",
                wallet: "your wallet",
                to: { accounts: true, own, app: appAddresses() },
                balance: () => icpBalance(own.account),
                stamped: true,
                send: async (to, amount, stamp) => {
                    if (!to) return refused("The address is missing.");
                    return to.kind == "account"
                        ? icpOutcome(
                              await window.api.icp_transfer(
                                  to.text,
                                  amount,
                                  stamp,
                              ),
                          )
                        : tokenOutcome(
                              await window.api.icrc_transfer(
                                  ICP_LEDGER_ID,
                                  to.principal,
                                  amount,
                                  ICP_FEE,
                                  stamp,
                              ),
                              "ICP",
                          );
                },
            }}
        />
    ));

const ownTokens = async () => {
    await window.reloadUser();
    return BigInt(window.user.balance);
};

export const sendTokens = (ledger: Principal, own: { principal: string }) => {
    const { token_symbol, token_decimals, transaction_fee } =
        window.backendCache.config;
    return openForm<Closed>((close) => (
        <Send
            close={close}
            spec={{
                title: `SEND ${token_symbol}`,
                verb: "SEND",
                symbol: token_symbol,
                decimals: token_decimals,
                fee: BigInt(transaction_fee),
                feeLabel: "Fee",
                wallet: "your wallet",
                // The app's canister is the ledger: it can't send what it receives.
                to: { accounts: false, own, stuck: [ledger.toText()] },
                balanceNow: BigInt(window.user.balance),
                balance: ownTokens,
                stamped: true,
                send: async (to, amount, stamp) => {
                    if (to?.kind != "principal")
                        return refused("The address is missing.");
                    return tokenOutcome(
                        await window.api.icrc_transfer(
                            ledger,
                            to.principal,
                            amount,
                            BigInt(transaction_fee),
                            stamp,
                        ),
                        token_symbol,
                    );
                },
            }}
        />
    ));
};

export const sendCredits = (to: { id: number; name: string }) =>
    openForm<Closed>((close) => (
        <Send
            close={close}
            spec={{
                title: "SEND CREDITS",
                verb: "SEND",
                symbol: "credits",
                one: "credit",
                decimals: 0,
                fee: BigInt(
                    window.backendCache.config.credit_transaction_fee ?? 1,
                ),
                feeLabel: "Fee",
                wallet: "your credits",
                to: { name: `@${to.name}` },
                balanceNow: BigInt(window.user.cycles),
                balance: async () => {
                    await window.reloadUser();
                    return BigInt(window.user.cycles);
                },
                stamped: false,
                send: async (_, amount) =>
                    callOutcome(
                        await window.api.call<any>(
                            "transfer_credits",
                            to.id,
                            Number(amount),
                        ),
                    ),
            }}
        />
    ));

export const sendTip = (post: { id: number; author: string }) => {
    const { token_symbol, token_decimals, minimal_tip } =
        window.backendCache.config;
    return openForm<Closed>((close) => (
        <Send
            close={close}
            spec={{
                title: "SEND A TIP",
                verb: "TIP",
                symbol: token_symbol,
                decimals: token_decimals,
                // Tips have a fee of their own.
                fee: BigInt(1),
                feeLabel: "Fee",
                wallet: "your wallet",
                to: { name: `@${post.author}` },
                minimum: BigInt(minimal_tip ?? 1),
                balanceNow: BigInt(window.user.balance),
                balance: ownTokens,
                stamped: false,
                send: async (_, amount) =>
                    callOutcome(
                        await window.api.call<any>(
                            "tip",
                            post.id,
                            Number(amount),
                        ),
                    ),
            }}
        />
    ));
};

const doneRows = (icp: bigint | null) => {
    const rows: [string, string][] = [
        ["Your credits now", window.user.cycles.toLocaleString("en-US")],
    ];
    if (icp != null) rows.push(["Your ICP wallet", icpText(icp)]);
    return rows;
};

const creditsText = (credits: number) =>
    `${credits.toLocaleString("en-US")} credits`;

const icpText = (e8s: bigint) => `${showAmount(e8s, 8)} ICP`;

const BuyCredits = ({
    own,
    close,
}: {
    own: { account: string };
    close: (value?: Closed) => void;
}) => {
    // Read once: the numbers of the page can change while the form is open, and a form that is
    // in the middle of a payment must not depend on them.
    const [prices] = React.useState(() => ({
        xdr: BigInt(window.backendCache.stats.e8s_for_one_xdr as any),
        surcharge: BigInt(
            window.backendCache.config.alps_surcharge_permyriad ?? 0,
        ),
    }));
    const [credits, setCredits] = React.useState(1000);
    // `undefined`: still loading. `null`: couldn't be loaded.
    const [icp, setIcp] = React.useState<bigint | null>();
    const [stage, setStage] = React.useState<
        "choose" | "asking" | "check" | "paying" | "result"
    >("choose");
    const [invoice, setInvoice] = React.useState<{
        account: string;
        e8s: bigint;
    }>();
    // ICP of an earlier payment at the payment address. `null`: unknown.
    const [waitingIcp, setWaitingIcp] = React.useState<bigint | null>(null);
    const [result, setResult] = React.useState<
        | { kind: "done"; added: number; found: boolean; icp: bigint | null }
        // The payment was used, so the credits were added, but the new number couldn't be read.
        | { kind: "used" }
        // `asking`: refused before anything was paid in this form.
        | { kind: "refused"; message: string; asking?: boolean }
        // The payment was sent or may have been sent, but the credits aren't there yet.
        | { kind: "unknown"; message: string }
    >();
    const before = React.useRef(window.user.cycles);
    const stamp = React.useRef<bigint | undefined>(undefined);
    // Set once the ledger confirmed the payment.
    const sent = React.useRef(false);
    const busy = React.useRef(false);
    const ready = useReady(stage);
    const resultButton = useFocusOnResult(stage == "result");
    // The buttons of a result are not hit by the second tap of a double tap.
    const settled = (action: () => void) => () => {
        if (ready) action();
    };

    const loadIcp = () => withLimit(icpBalance(own.account));
    // A wallet that couldn't be read again keeps its last known value.
    const refreshIcp = () =>
        loadIcp().then((value) =>
            setIcp((known) => (value == null && known != null ? known : value)),
        );

    // ICP can arrive while the form is open: the wallet is read at every step, when the member
    // comes back to the page, and every few seconds while a choice or a price is shown.
    const choosing = stage == "choose" || stage == "check";
    React.useEffect(() => {
        if (!choosing) return;
        refreshIcp();
        const timer = setInterval(refreshIcp, 10000);
        const back = () => {
            if (document.visibilityState == "visible") refreshIcp();
        };
        document.addEventListener("visibilitychange", back);
        return () => {
            clearInterval(timer);
            document.removeEventListener("visibilitychange", back);
        };
    }, [stage]);

    // The credits as they are now, and not as the page knew them some minutes ago.
    React.useEffect(() => {
        withLimit(window.reloadUser()).then(() => {
            if (!sent.current) before.current = window.user.cycles;
        });
    }, []);

    const priceOf = (amount: number) =>
        creditPrice(amount, prices.xdr, prices.surcharge);
    // The price as far as the page can tell. The invoice has the last word.
    const estimate = priceOf(credits);
    const short = (price: bigint) => icp != null && icp < price + ICP_FEE;

    // The credits are there. Nothing in here may fail: it would look as if they weren't.
    const added = async (found: boolean, invoiced: unknown) => {
        await withLimit(window.reloadUser());
        const now = window.user.cycles;
        // The paid invoice says how many credits it was for. An invoice from long ago doesn't.
        const minted = Number(invoiced);
        setResult({
            kind: "done",
            added:
                minted > 0
                    ? minted
                    : now > before.current
                      ? now - before.current
                      : credits,
            found,
            icp: await loadIcp(),
        });
    };

    const waiting = (message: string) =>
        setResult({ kind: "unknown", message });

    // Asks the backend for the invoice: the price and where to pay it. A payment that arrived
    // earlier is converted by the same call.
    const ask = async (amount: number = credits) => {
        if (busy.current) return;
        busy.current = true;
        setStage("asking");
        // An earlier payment can have been used by a question whose answer got lost.
        const unanswered = async () => {
            await withLimit(window.reloadUser());
            const gained = window.user.cycles - before.current;
            // Only an amount that can be bought: credits also arrive in other ways.
            if (CREDIT_AMOUNTS.includes(gained)) await added(true, gained);
            else
                setResult({
                    kind: "refused",
                    asking: true,
                    message: "There was no answer. Please try again.",
                });
        };
        try {
            if (amount != credits) setCredits(amount);
            const response = await window.api.call<any>("mint_credits", amount);
            if (!response || "Err" in response) {
                if (response && response.Err != UNCLEAR_RESULT)
                    setResult({
                        kind: "refused",
                        asking: true,
                        message: String(response.Err),
                    });
                else await unanswered();
                setStage("result");
            } else if (response.Ok.paid) {
                await added(true, response.Ok.credits);
                setStage("result");
            } else {
                const account = hex(response.Ok.account);
                setInvoice({ account, e8s: BigInt(response.Ok.e8s) });
                // Too little for this amount, or the backend had used it.
                setWaitingIcp(await withLimit(icpBalance(account)));
                setStage("check");
            }
        } catch (error) {
            console.error(error);
            try {
                await unanswered();
            } catch (_) {
                setResult({
                    kind: "refused",
                    asking: true,
                    message: "There was no answer. Please try again.",
                });
            }
            setStage("result");
        }
        busy.current = false;
    };

    // Looks whether the payment arrived and converts it.
    const convert = async () => {
        const response = await window.api.call<any>("mint_credits", credits);
        if (response && "Ok" in response && response.Ok.paid) {
            await added(false, response.Ok.credits);
            return;
        }
        // The credits can be there although the answer that said so got lost.
        await withLimit(window.reloadUser());
        const gained = window.user.cycles - before.current;
        if (gained >= credits) {
            await added(false, gained);
            return;
        }
        const SAFE = "Checking again never pays a second time.";
        if (!response || !("Ok" in response)) {
            // A refusal of the app, or no answer at all.
            const reason =
                response && response.Err != UNCLEAR_RESULT
                    ? capital(String(response.Err))
                    : "";
            waiting(
                sent.current
                    ? reason
                        ? `${reason}\n\nYour payment was sent and your ICP isn't lost. ${SAFE}`
                        : `Your payment was sent, but no answer came back about the credits. Your ICP isn't lost. ${SAFE}`
                    : reason
                      ? `${reason}\n\n${SAFE}`
                      : `No answer came back, so it isn't known whether a payment arrived. ${SAFE}`,
            );
            return;
        }
        // An unpaid invoice: the backend asked the ledger itself and found too little at the
        // payment address. What lies there now tells the rest.
        const there = invoice
            ? await withLimit(icpBalance(invoice.account))
            : null;
        if (there == null)
            waiting(
                sent.current
                    ? `Your payment was sent, but it couldn't be found out whether the credits were added. Your ICP isn't lost. ${SAFE}`
                    : `It couldn't be found out whether a payment arrived. ${SAFE}`,
            );
        else if (there > ICP_FEE)
            waiting(
                `${icpText(there)} are at your payment address, but they weren't turned into credits yet. Your ICP isn't lost: check again in a moment. ${SAFE}`,
            );
        else if (sent.current)
            // It arrived and is gone from there: only a purchase takes it away.
            setResult({ kind: "used" });
        else {
            const wallet = await loadIcp();
            waiting(
                "No payment has arrived at your payment address." +
                    (wallet == null
                        ? ""
                        : ` Your ICP wallet holds ${icpText(wallet)}.`) +
                    " If that is less than before, check again in a minute; otherwise nothing was paid.",
            );
        }
    };

    const pay = async () => {
        if (busy.current || !invoice) return;
        busy.current = true;
        setStage("paying");
        try {
            // What is there before the payment, to recognize the new credits afterwards.
            await withLimit(window.reloadUser());
            before.current = window.user.cycles;
            stamp.current = BigInt(Date.now()) * BigInt(1000000);
            const transfer = () =>
                window.api
                    .icp_transfer(invoice.account, invoice.e8s, stamp.current)
                    .then(icpOutcome);
            let outcome = await transfer();
            if (outcome.result == "stamp") {
                // The ledger answered, so nothing was paid: once more without the time.
                stamp.current = undefined;
                outcome = await transfer();
                if (outcome.result == "stamp")
                    outcome = refused("The ICP ledger refused the payment.");
            }
            if (outcome.result == "refused")
                setResult({ kind: "refused", message: outcome.message });
            else if (outcome.result == "unknown")
                waiting(
                    "No answer came back, so the payment may or may not have been made.\n\nPlease don't pay again: check for the payment first.",
                );
            else {
                sent.current = true;
                await convert();
            }
        } catch (error) {
            console.error(error);
            waiting(
                "No answer came back, so the payment may or may not have been made.\n\nPlease don't pay again: check for the payment first.",
            );
        }
        busy.current = false;
        setStage("result");
    };

    const check = async () => {
        if (busy.current) return;
        busy.current = true;
        setStage("paying");
        try {
            await convert();
        } catch (error) {
            console.error(error);
            waiting("There was no answer. Please check again in a moment.");
        }
        busy.current = false;
        setStage("result");
    };

    const title = "BUY CREDITS";

    if (stage == "choose")
        return (
            <Shell title={title} step="1 OF 2" onLeave={() => close()}>
                <div className="form_label">How many credits?</div>
                <div className="form_choices" role="radiogroup">
                    {CREDIT_AMOUNTS.map((amount) => (
                        <button
                            key={amount}
                            role="radio"
                            aria-checked={amount == credits}
                            className={`form_choice ${
                                amount == credits ? "form_choice_on" : ""
                            }`}
                            data-testid={`form-credits-${amount}`}
                            onClick={() => setCredits(amount)}
                        >
                            {amount.toLocaleString("en-US")}
                        </button>
                    ))}
                </div>
                <div className="form_rows">
                    <Row
                        label="Price, about"
                        value={icpText(estimate)}
                        strong={true}
                        testId="form-price"
                    />
                    <Row
                        label="Your ICP wallet"
                        value={
                            icp === undefined
                                ? "…"
                                : icp === null
                                  ? "couldn't be loaded"
                                  : icpText(icp)
                        }
                        bad={short(estimate)}
                        testId="form-icp"
                    />
                </div>
                {short(estimate) ? (
                    <>
                        <div
                            className="form_hint form_bad"
                            data-testid="form-short"
                        >
                            Not enough ICP in your wallet for this amount.
                        </div>
                        <div className="form_hint">
                            Send ICP to your account first:{" "}
                            <CopyToClipboard
                                value={own.account}
                                displayMap={(account) =>
                                    `${account.slice(0, 8)}…${account.slice(-8)}`
                                }
                            />
                        </div>
                        <div className="form_hint" data-testid="form-paid-hint">
                            Paid already? CONTINUE looks for your payment.
                        </div>
                    </>
                ) : (
                    <div className="form_hint">
                        Paid from your ICP wallet. You see the exact price
                        before you pay.
                    </div>
                )}
                <div className="form_buttons">
                    <button data-testid="form-cancel" onClick={() => close()}>
                        CANCEL
                    </button>
                    <button
                        className="active"
                        data-testid="form-continue"
                        onClick={() => ask()}
                    >
                        CONTINUE
                    </button>
                </div>
            </Shell>
        );

    if (stage == "asking")
        return (
            <Shell title={title} centered={true}>
                <Working text="Getting the exact price…" />
            </Shell>
        );

    if (stage == "check" && invoice) {
        const total = invoice.e8s + ICP_FEE;
        const waits = waitingIcp != null && waitingIcp > ICP_FEE;
        // The largest amount the waiting ICP pay for by themselves.
        const covered = waits
            ? [...CREDIT_AMOUNTS]
                  .reverse()
                  .find((amount) => priceOf(amount) <= (waitingIcp as bigint))
            : undefined;
        return (
            <Shell title={title} step="2 OF 2 · CHECK" onLeave={() => close()}>
                <div className="form_label">You get</div>
                <div className="form_big" data-testid="form-check-amount">
                    {creditsText(credits)}
                </div>
                <div className="form_rows">
                    <Row
                        label="Price"
                        value={icpText(invoice.e8s)}
                        testId="form-check-price"
                    />
                    <Row label="Network fee" value={icpText(ICP_FEE)} />
                    <Row
                        label="Leaves your ICP wallet"
                        value={icpText(total)}
                        strong={true}
                        testId="form-check-total"
                    />
                    {icp != null && (
                        <Row
                            label="ICP left after"
                            value={icpText(icp - total)}
                            bad={short(invoice.e8s)}
                            testId="form-check-after"
                        />
                    )}
                </div>
                {short(invoice.e8s) && (
                    <>
                        <div
                            className="form_hint form_bad"
                            data-testid="form-short"
                        >
                            Not enough ICP in your wallet for this.
                        </div>
                        <div className="form_hint">
                            Send ICP to your account:{" "}
                            <CopyToClipboard
                                value={own.account}
                                displayMap={(account) =>
                                    `${account.slice(0, 8)}…${account.slice(-8)}`
                                }
                            />
                        </div>
                    </>
                )}
                {waits && (
                    <div className="form_hint" data-testid="form-waiting">
                        <span>{icpText(waitingIcp as bigint)}</span> from an
                        earlier payment of yours are waiting at your payment
                        address.{" "}
                        {covered
                            ? `That pays for ${creditsText(covered)}.`
                            : "That isn't enough for an amount by itself: it comes back to your wallet with your next purchase."}
                    </div>
                )}
                {covered && (
                    <div className="form_buttons">
                        <button
                            className="active"
                            data-testid="form-use-waiting"
                            onClick={() => ready && ask(covered)}
                        >
                            GET {creditsText(covered).toUpperCase()} WITH IT
                        </button>
                    </div>
                )}
                <div className="form_buttons">
                    <button
                        data-testid="form-back"
                        onClick={() => setStage("choose")}
                    >
                        BACK
                    </button>
                    <button
                        className="active"
                        disabled={!ready || short(invoice.e8s)}
                        data-off={short(invoice.e8s)}
                        data-testid="form-confirm"
                        onClick={pay}
                    >
                        PAY {icpText(total)}
                    </button>
                </div>
            </Shell>
        );
    }

    if (stage == "paying" || !result)
        return (
            <Shell title={title} centered={true}>
                <Working text="Working on your credits…" />
            </Shell>
        );

    if (result.kind == "done")
        return (
            <Shell title={title} centered={true} onLeave={() => close("done")}>
                <ResultView
                    kind="done"
                    headline={`${creditsText(result.added)} added`}
                    text={
                        result.found
                            ? "An earlier payment of yours was found and used. Nothing was paid just now."
                            : undefined
                    }
                    rows={doneRows(result.icp)}
                    buttons={
                        <button
                            ref={resultButton}
                            className="active"
                            data-testid="form-close"
                            onClick={settled(() => close("done"))}
                        >
                            OK
                        </button>
                    }
                />
            </Shell>
        );

    if (result.kind == "used")
        return (
            <Shell title={title} centered={true} onLeave={() => close("done")}>
                <ResultView
                    kind="done"
                    headline="Payment used"
                    text={
                        "Your payment arrived and was used, so your credits were added.\n\nThis page couldn't read your new number of credits: you see it in your wallet, or after reloading the page."
                    }
                    buttons={
                        <button
                            ref={resultButton}
                            className="active"
                            data-testid="form-close"
                            onClick={settled(() => close("done"))}
                        >
                            OK
                        </button>
                    }
                />
            </Shell>
        );

    if (result.kind == "refused")
        return (
            <Shell title={title} centered={true} onLeave={() => close()}>
                <ResultView
                    kind="refused"
                    headline="Not bought"
                    text={`${capital(result.message)}\n\n${
                        result.asking
                            ? "Nothing was paid just now."
                            : "Nothing was paid."
                    }`}
                    buttons={
                        <>
                            <button
                                data-testid="form-back"
                                onClick={settled(() => setStage("choose"))}
                            >
                                BACK
                            </button>
                            <button
                                ref={resultButton}
                                className="active"
                                data-testid="form-close"
                                onClick={settled(() => close())}
                            >
                                CLOSE
                            </button>
                        </>
                    }
                />
            </Shell>
        );

    return (
        <Shell title={title} centered={true} onLeave={() => close("unknown")}>
            <ResultView
                kind="unknown"
                headline="Not finished"
                text={result.message}
                buttons={
                    <>
                        <button
                            data-testid="form-close"
                            onClick={settled(() => close("unknown"))}
                        >
                            CLOSE
                        </button>
                        <button
                            ref={resultButton}
                            className="active"
                            data-testid="form-retry"
                            onClick={settled(check)}
                        >
                            CHECK PAYMENT
                        </button>
                    </>
                }
            />
        </Shell>
    );
};

export const buyCredits = (own: { account: string }) =>
    openForm<Closed>((close) => <BuyCredits own={own} close={close} />);
