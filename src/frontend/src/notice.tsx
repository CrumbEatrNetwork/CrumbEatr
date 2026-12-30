import * as React from "react";
import { createRoot, Root } from "react-dom/client";
import { Close } from "./icons";

// The app's own messages, in place of the browser's alert box. A small one appears at the bottom
// of the screen and leaves the page usable. An important one appears in the middle of the screen
// and stays until it is closed. The text is always shown as plain text.

type Kind = "error" | "note" | "done";

type Item = {
    id: number;
    text: string;
    kind: Kind;
    important: boolean;
    // How often the same message arrived while this one was shown.
    repeats: number;
    waiting: (() => void)[];
    // A small message can offer one thing to do. Pressing its button closes the message.
    action?: Action;
};

type Action = { label: string; run: () => void };

const LABELS: { [kind in Kind]: string } = {
    error: "ERROR",
    note: "NOTE",
    done: "DONE",
};

// At most this many small messages are shown at once, the others wait.
const MAX_SHOWN = 3;
// A message with good news closes by itself after this time.
const DONE_MS = 4500;
// For this long the button of an important message can't be pressed.
const GUARD_MS = 400;

let items: Item[] = [];
let nextId = 1;
let root: Root | null = null;
// Set if the messages couldn't be drawn: the browser's own box is used from then on.
let broken = false;
const listeners = new Set<() => void>();

const emit = () => listeners.forEach((listener) => listener());
const subscribe = (listener: () => void) => {
    listeners.add(listener);
    return () => {
        listeners.delete(listener);
    };
};

const browserBox = (text: string, kind: Kind) =>
    window.alert(kind == "error" ? `Error: ${text}` : text);

const close = (id: number) => {
    const item = items.find((item) => item.id == id);
    if (!item) return;
    items = items.filter((item) => item.id != id);
    emit();
    item.waiting.forEach((resolve) => resolve());
};

// Whatever goes wrong while drawing, nobody loses a message: they all go to the browser's box.
class Boundary extends React.Component<
    { children: React.ReactNode },
    { failed: boolean }
> {
    override state = { failed: false };

    static getDerivedStateFromError() {
        return { failed: true };
    }

    override componentDidCatch() {
        broken = true;
        const pending = items;
        items = [];
        pending.forEach((item) => {
            browserBox(item.text, item.kind);
            item.waiting.forEach((resolve) => resolve());
        });
    }

    override render() {
        return this.state.failed ? null : this.props.children;
    }
}

const Label = ({ kind }: { kind: Kind }) => (
    <span className={`notice_label notice_${kind}`}>{LABELS[kind]}</span>
);

const Text = ({ text }: { text: string }) => (
    <div className="notice_text" dir="auto" data-testid="notice-text">
        {text}
    </div>
);

const Small = ({ item }: { item: Item }) => {
    // Counts the starts of the closing timer: the gauge under the text runs anew with each one.
    const [run, setRun] = React.useState(0);

    React.useEffect(() => {
        if (item.kind != "done") return;
        let timer: any = null;
        const start = () => {
            clearTimeout(timer);
            // Nobody reads a message in a tab that isn't shown.
            if (document.hidden) return;
            timer = setTimeout(() => close(item.id), DONE_MS);
            setRun((n) => n + 1);
        };
        start();
        document.addEventListener("visibilitychange", start);
        return () => {
            clearTimeout(timer);
            document.removeEventListener("visibilitychange", start);
        };
    }, [item.id, item.repeats]);

    return (
        <div
            className={`notice notice_small notice_edge_${item.kind}`}
            role={item.kind == "done" ? "status" : "alert"}
            data-testid="notice"
            data-kind={item.kind}
        >
            <div className="notice_body">
                <Label kind={item.kind} />
                <Text text={item.text} />
                {item.action && (
                    <button
                        className="active notice_action"
                        data-testid="notice-action"
                        onClick={() => {
                            const { run } = item.action as Action;
                            close(item.id);
                            run();
                        }}
                    >
                        {item.action.label}
                    </button>
                )}
                {item.kind == "done" && (
                    <div
                        key={run}
                        className="notice_gauge"
                        style={{ animationDuration: `${DONE_MS}ms` }}
                        aria-hidden="true"
                        data-testid="notice-gauge"
                    />
                )}
            </div>
            <button
                className="notice_close"
                aria-label="Close"
                data-testid="notice-close"
                onClick={() => close(item.id)}
            >
                <Close classNameArg="notice_x" size={18} />
            </button>
        </div>
    );
};

const Important = ({ item }: { item: Item }) => {
    const button = React.useRef<HTMLButtonElement>(null);
    // The button works after a moment only: a tap or a key that was on its way when the message
    // appeared doesn't close it.
    const [ready, setReady] = React.useState(false);

    React.useEffect(() => {
        const before = document.activeElement as HTMLElement | null;
        before?.blur?.();
        const timer = setTimeout(() => setReady(true), GUARD_MS);
        return () => {
            clearTimeout(timer);
            if (before && document.contains(before)) before.focus?.();
        };
    }, [item.id]);

    React.useEffect(() => {
        if (!ready) return;
        button.current?.focus();
        const onKey = (event: KeyboardEvent) => {
            if (event.key == "Tab") {
                // The button is the only thing to reach while the message is open.
                event.preventDefault();
                button.current?.focus();
            } else if (event.key == "Escape") {
                event.preventDefault();
                close(item.id);
            }
        };
        window.addEventListener("keydown", onKey, true);
        return () => window.removeEventListener("keydown", onKey, true);
    }, [item.id, ready]);

    return (
        <div className="notice_backdrop" data-testid="notice-backdrop">
            <div
                className="notice notice_important"
                role="alertdialog"
                aria-modal="true"
                data-testid="notice"
                data-kind={item.kind}
            >
                <Label kind={item.kind} />
                <Text text={item.text} />
                <button
                    ref={button}
                    className="active notice_ok"
                    data-testid="notice-ok"
                    disabled={!ready}
                    onClick={() => close(item.id)}
                >
                    OK
                </button>
            </div>
        </div>
    );
};

const Notices = () => {
    const list = React.useSyncExternalStore(subscribe, () => items);
    const small = list.filter((item) => !item.important);
    const important = list.find((item) => item.important);
    const waiting = small.length - MAX_SHOWN;
    return (
        <>
            <div className="notice_stack">
                {small.slice(0, MAX_SHOWN).map((item) => (
                    <Small key={item.id} item={item} />
                ))}
                {waiting > 0 && (
                    <div className="notice_more" data-testid="notice-more">
                        {waiting} more
                    </div>
                )}
            </div>
            {important && <Important key={important.id} item={important} />}
        </>
    );
};

const mount = () => {
    if (root) return;
    const node = document.createElement("div");
    node.id = "notices";
    document.body.appendChild(node);
    root = createRoot(node);
    root.render(
        <Boundary>
            <Notices />
        </Boundary>,
    );
};

const show = (
    message: unknown,
    kind: Kind,
    important: boolean,
    action?: Action,
) =>
    new Promise<void>((resolve) => {
        // The label says what kind of message it is.
        const text = String(message).replace(/^Error: /, "");
        try {
            if (broken) throw new Error("the messages can't be drawn");
            const same = items.find(
                (item) =>
                    item.text == text &&
                    item.kind == kind &&
                    item.important == important,
            );
            if (same) {
                // The same message is shown once.
                items = items.map((item) =>
                    item == same
                        ? {
                              ...item,
                              repeats: item.repeats + 1,
                              waiting: [...item.waiting, resolve],
                          }
                        : item,
                );
            } else {
                mount();
                items = [
                    ...items,
                    {
                        id: nextId++,
                        text,
                        kind,
                        important,
                        repeats: 0,
                        waiting: [resolve],
                        action,
                    },
                ];
            }
            emit();
        } catch (_) {
            browserBox(text, kind);
            resolve();
        }
    });

// Small messages: something went wrong, something needs attention, something worked.
export const showError = (message: unknown) => {
    show(message, "error", false);
};
export const showNote = (message: unknown) => {
    show(message, "note", false);
};
export const showDone = (message: unknown) => {
    show(message, "done", false);
};

// A note with one thing to do. `run` is called from the press itself.
export const showAction = (
    message: unknown,
    label: string,
    run: () => void,
) => {
    show(message, "note", false, { label, run });
};

// A message about funds or the account itself. The promise resolves when it was closed.
export const showImportant = (message: unknown, kind: Kind = "error") =>
    show(message, kind, true);
