// Notifications on this device: the app's side. The steps that talk to Internet Identity and the
// script the browser wakes for a push are one separate file (sw.js), loaded only where needed.
import { STAGING_MODE } from "./env";
import { closeNotificationsAbout } from "./inbox";
import { showAction, showDone, showError, showNote } from "./notice";

const NAME = "ce-push";
const ON = "push:on";
const ASKED = "push:asked";
const HIDDEN_AT = "push:hidden";
const HANDLED = "push:handled";
// Set by a sign-in that renewed notifications too. Once the member's data is here, the app asks
// whether they are still allowed and registers the device again.
const NEXT = "push:next";
// Set while this tab has tried the sign-in for both, so that it is tried once only.
const TRIED = "push:tried";
const DAY = 24 * 3600 * 1000;

export type PushStatus = {
    canPush: boolean;
    mustInstall: boolean;
    oldIcon: boolean;
    permission: string;
    account: string | null;
    allowed: boolean;
    device: "subscribed" | "disabled" | "not-subscribed";
    elsewhere: boolean;
};

export type PushAddon = {
    status: () => Promise<PushStatus>;
    account: () => Promise<string | null>;
    allow: (
        lifetimeDays?: number,
    ) => Promise<{ account: string | null; allowed: boolean; until: number }>;
    both: (
        loginKey: Uint8Array,
        lifetimeDays?: number,
        loginDays?: number,
    ) => Promise<{
        account: string | null;
        until: number;
        login: unknown;
        loginAccount: string | null;
    }>;
    renewed: () => Promise<{
        account: string | null;
        allowed: boolean;
        device: PushStatus["device"];
    }>;
    subscribe: () => Promise<string>;
    onlyHere: () => Promise<unknown>;
    pass: (sender: string, account: string) => Promise<string>;
    passHash: () => Promise<string | null>;
    off: () => Promise<void>;
    log: () => Promise<string[]>;
    note: (text: string) => Promise<unknown>;
    report: (sender: string, text: string) => Promise<void>;
};

// What the app remembers about notifications on this device: for which account they were switched
// on and when their sign-in ends.
export type PushState = { account: string; until: number };

export const pushSender = (): string =>
    window.backendCache?.config?.push_sender || "";

export const pushState = (): PushState | null => {
    try {
        const state = JSON.parse(localStorage.getItem(ON) || "null");
        return state &&
            typeof state.account == "string" &&
            typeof state.until == "number"
            ? state
            : null;
    } catch (_) {
        return null;
    }
};

const remember = (state: PushState) =>
    localStorage.setItem(ON, JSON.stringify(state));

let loading: Promise<PushAddon> | null = null;
export const loadAddon = (): Promise<PushAddon> => {
    if (window.cePush) return Promise.resolve(window.cePush);
    if (!loading)
        loading = new Promise<PushAddon>((resolve, reject) => {
            const script = document.createElement("script");
            script.src = "/sw.js";
            script.onload = () =>
                window.cePush
                    ? resolve(window.cePush)
                    : reject(new Error("notifications couldn't be loaded"));
            script.onerror = () => {
                loading = null;
                script.remove();
                reject(new Error("notifications couldn't be loaded"));
            };
            document.head.appendChild(script);
        });
    return loading;
};

const setDevice = async (hash: string, on: boolean) => {
    const result = await window.api.call<any>("push_device", hash, on);
    if (!result || "Err" in result)
        throw new Error(result?.Err || "no answer from the app");
};

// On the test network a shorter sign-in can be asked for, to try what happens when it ends.
const testLifetime = () =>
    (STAGING_MODE && Number(localStorage.getItem("push:test-days"))) ||
    undefined;

// The first step, run from a tap: sign in for notifications and allow them at Internet Identity.
// Used for renewing as well. Nothing may be awaited before `addon.allow`: Internet Identity's window
// only opens while the tap still counts.
export const allowPush = async (addon: PushAddon) => {
    const before = pushState();
    let answer;
    try {
        answer = await addon.allow(testLifetime());
    } catch (error) {
        // Given up half-way, for example with the window closed. A sign-in for notifications may
        // have been made already. It only stays where notifications were on before, and only for
        // this same member.
        const signedIn = await addon.account().catch(() => null);
        if (!before || (signedIn && signedIn != window.principalId))
            await endPush().catch(() => undefined);
        throw error;
    }
    const { account, allowed, until } = answer;
    if (!account || account != window.principalId) {
        // Another Internet Identity account than the one this member uses here.
        await endPush().catch(() => undefined);
        throw new Error(
            "That was another account than the one you are signed in with here.",
        );
    }
    if (!allowed) {
        await endPush().catch(() => undefined);
        throw new Error("Notifications were not allowed.");
    }
    remember({ account, until });
    // Registered again each time: the app forgets a device that didn't renew for long.
    await setDevice(await addon.pass(pushSender(), account), true);
    // From now on the app follows a tapped notification, not only after its next start.
    listenForTaps();
};

// A member's sign-in ends after 30 days, and so does the one for notifications. On a device that
// had notifications on, the next sign-in renews both with one visit to Internet Identity. This gets
// it ready while the sign-in page is shown: the tap itself has to open Internet Identity's window
// at once. `loginKey` gives the public key of this tab's login key.
let prepared: { addon: PushAddon; loginKey: Uint8Array } | null = null;
let preparing = false;
export const prepareSignIn = async (
    loginKey: () => Promise<Uint8Array | null>,
) => {
    if (prepared || preparing || window.principalId) return;
    if (!pushState() || !pushSender() || !("serviceWorker" in navigator))
        return;
    try {
        if (sessionStorage.getItem(TRIED)) return;
    } catch (_) {
        return;
    }
    preparing = true;
    try {
        const [addon, key] = await Promise.all([loadAddon(), loginKey()]);
        if (key && typeof addon.both == "function")
            prepared = { addon, loginKey: key };
    } catch (_) {
        // The normal sign-in runs.
    }
    preparing = false;
};

// Run from the tap on the Internet Identity button. Answers false when the normal sign-in should
// run. `store` keeps the app's sign-in where the app's sign-in library finds it. Whatever goes
// wrong, the member's next tap is the normal sign-in, and renewing by hand stays possible.
export const signInWithPush = (
    store: (login: unknown) => Promise<void>,
): boolean => {
    const state = pushState();
    if (!prepared || !state) return false;
    const { addon, loginKey } = prepared;
    prepared = null;
    let asked: ReturnType<PushAddon["both"]>;
    try {
        asked = addon.both(loginKey, testLifetime(), testLifetime());
    } catch (_) {
        // No window was opened: the normal sign-in may still open one with this tap.
        return false;
    }
    try {
        sessionStorage.setItem(TRIED, "1");
    } catch (_) {
        // Switched off.
    }
    asked
        .then(async ({ account, until, login, loginAccount }) => {
            // Only for the member notifications were on for; for anybody else they end once the
            // app has started (startPush).
            if (
                account &&
                account == state.account &&
                (!loginAccount || loginAccount == account)
            ) {
                remember({ account, until });
                localStorage.setItem(NEXT, "check");
            }
            if (!login) return;
            await store(login);
            location.reload();
        })
        .catch((error) => showError(error?.message || error));
    return true;
};

// Switches everything off on this device and has its pass forgotten.
export const endPush = async () => {
    const state = pushState();
    localStorage.removeItem(ON);
    localStorage.removeItem(ASKED);
    localStorage.removeItem(NEXT);
    const addon = await loadAddon();
    const hash = await addon.passHash();
    await Promise.all([
        hash && window.principalId && state?.account == window.principalId
            ? setDevice(hash, false).catch(() => undefined)
            : undefined,
        addon.off(),
    ]);
};

// For a sign-out: takes everything notifications keep on this device off it, the sign-in for them
// above all. It needs neither the network nor the add-on, so it also works where the careful way
// (endPush) could not finish, and for a device where switching on was given up half-way.
export const wipePush = async () => {
    for (const key of [ON, ASKED, NEXT, HIDDEN_AT, HANDLED])
        localStorage.removeItem(key);
    // Empties a database. It is not removed: a removal waits for everything that still has the
    // database open, the background script for one, and until it is through nothing can open it.
    const emptied = async (name: string) => {
        try {
            const list = await indexedDB.databases();
            if (!list.some((one) => one.name == name)) return;
        } catch (_) {
            // A browser that can't list them: the opening below makes none either.
        }
        await new Promise<void>((resolve) => {
            try {
                const open = indexedDB.open(name);
                // Not there: it is not made.
                open.onupgradeneeded = () => open.transaction?.abort();
                open.onerror = open.onblocked = () => resolve();
                open.onsuccess = () => {
                    const db = open.result;
                    const close = () => {
                        db.close();
                        resolve();
                    };
                    try {
                        const names = Array.from(db.objectStoreNames);
                        if (!names.length) return close();
                        const tx = db.transaction(names, "readwrite");
                        names.forEach((one) => tx.objectStore(one).clear());
                        tx.oncomplete = tx.onerror = tx.onabort = close;
                    } catch (_) {
                        close();
                    }
                };
            } catch (_) {
                resolve();
            }
        });
    };
    const unsubscribed = (async () => {
        try {
            const registration =
                await navigator.serviceWorker?.getRegistration();
            const subscription =
                await registration?.pushManager?.getSubscription();
            await subscription?.unsubscribe();
        } catch (_) {
            // Nothing to take away.
        }
    })();
    await Promise.race([
        Promise.all([
            unsubscribed,
            // Ours, and the three the sign-in library for notifications keeps beside the app's own.
            ...[
                NAME,
                `${NAME}-auth`,
                "auth-client-state-db",
                "auth-client-notifications",
            ].map(emptied),
        ]),
        new Promise((resolve) => setTimeout(resolve, 2000)),
    ]);
};

// The same store the background script uses.
const store = <T>(
    mode: IDBTransactionMode,
    run: (kv: IDBObjectStore) => IDBRequest | void,
) =>
    new Promise<T | undefined>((resolve, reject) => {
        const open = indexedDB.open(NAME, 1);
        open.onupgradeneeded = () => open.result.createObjectStore("kv");
        open.onerror = () => reject(open.error);
        open.onsuccess = () => {
            const db = open.result;
            try {
                const tx = db.transaction("kv", mode);
                const request = run(tx.objectStore("kv"));
                tx.oncomplete = () => {
                    db.close();
                    resolve(request ? request.result : undefined);
                };
                tx.onerror = tx.onabort = () => {
                    db.close();
                    reject(tx.error);
                };
            } catch (error) {
                db.close();
                reject(error);
            }
        };
    });
const getState = <T>(key: string) =>
    store<T>("readonly", (kv) => kv.get(key)).catch(() => undefined);
const dropState = (key: string) =>
    store("readwrite", (kv) => kv.delete(key)).catch(() => undefined);

const readLocal = <T>(key: string, fallback: T): T => {
    try {
        const value = JSON.parse(localStorage.getItem(key) || "null");
        return value === null ? fallback : value;
    } catch (_) {
        return fallback;
    }
};
const writeLocal = (key: string, value: unknown) => {
    try {
        localStorage.setItem(key, JSON.stringify(value));
    } catch (_) {
        // Full or switched off.
    }
};

// Where a tapped notification leads. A phone doesn't always run the tap code, so there are three
// ways: the background script asks the open app; it left the destination and the app finds it when
// it wakes or starts; or a notification that arrived while the app was away is gone from the
// phone's list when the app comes to the front, which is taken as a tap. Only addresses inside the
// app are followed.
let going = false;
const go = async (url: string, tag: string) => {
    if (going) return;
    let target;
    try {
        target = new URL(url, location.href);
    } catch (_) {
        return;
    }
    if (target.origin != location.origin || target.pathname != "/") return;
    going = true;
    setTimeout(() => (going = false), 5000);
    if (tag)
        writeLocal(
            HANDLED,
            [...readLocal<string[]>(HANDLED, []), tag].slice(-40),
        );
    writeLocal(HIDDEN_AT, Date.now());
    await dropState("tap");
    location.hash = target.hash || "#/inbox";
    // What was tapped has been read: its entry in the inbox closes too. It only just arrived, so
    // the member's data is read again first, which also shows the bell what else is new.
    try {
        await window.reloadUser();
        closeNotificationsAbout(target.hash);
    } catch (_) {
        // The inbox still shows it.
    }
};

type Tap = { url: string; tag: string; at: number };
type Shown = { url: string; tag: string; at: number };

const arrive = async () => {
    if (going) return;
    const now = Date.now();
    const tap = await getState<Tap>("tap");
    if (tap && typeof tap.url == "string" && now - tap.at < 30000)
        return go(tap.url, tap.tag);
    const shown = await getState<Shown[]>("shown");
    if (!Array.isArray(shown) || !shown.length) return;
    let onScreen: string[];
    try {
        const registration = await navigator.serviceWorker.getRegistration();
        if (!registration) return;
        onScreen = (await registration.getNotifications()).map(
            (one) => one.tag,
        );
    } catch (_) {
        return;
    }
    const handled = readLocal<string[]>(HANDLED, []);
    const gone = shown.filter(
        (one) =>
            one.tag &&
            !onScreen.includes(one.tag) &&
            !handled.includes(one.tag),
    );
    if (!gone.length || going) return;
    writeLocal(HANDLED, [...handled, ...gone.map((one) => one.tag)].slice(-40));
    const away = readLocal<number>(HIDDEN_AT, 0);
    const fresh = gone.filter(
        (one) => one.url && one.at > away && now - one.at < 10 * 60000,
    );
    const newest = fresh[fresh.length - 1];
    if (newest) return go(newest.url, newest.tag);
};

// Notifications are renewed together with the member's sign-in. Where that did not happen and
// their sign-in has ended, the app offers to switch them on again, at most once a day. It is the
// same switching on as in the settings.
const offerRenewal = (state: PushState) => {
    if (state.until > Date.now()) return;
    if (Date.now() - readLocal<number>(ASKED, 0) < DAY) return;
    writeLocal(ASKED, Date.now());
    // Loaded before the tap, so that the tap itself can open Internet Identity.
    loadAddon().then(
        (addon) =>
            showAction(
                "Notifications on this device have paused.",
                "TURN ON",
                () =>
                    allowPush(addon).then(
                        async () => {
                            const now = await addon.status().catch(() => null);
                            if (now?.device == "subscribed")
                                showDone(
                                    "Notifications are on for this device.",
                                );
                            else
                                showNote(
                                    "One more step: finish under Notifications in the settings.",
                                );
                        },
                        (error) => showError(error?.message || error),
                    ),
            ),
        () => undefined,
    );
};

// After a sign-in that renewed notifications too. Without a window: are they still allowed at
// Internet Identity, and is this device still subscribed?
const finishRenewal = (state: PushState) =>
    loadAddon()
        .then(async (addon) => {
            const now = await addon.renewed();
            if (now.account == state.account && !now.allowed) {
                // Switched off at Internet Identity meanwhile.
                await endPush();
                return;
            }
            if (now.account != state.account || now.device != "subscribed") {
                // Something is missing that takes a tap: the app offers to renew.
                localStorage.removeItem(NEXT);
                localStorage.removeItem(ASKED);
                remember({ account: state.account, until: 0 });
                offerRenewal({ account: state.account, until: 0 });
                return;
            }
            // As after every renewal: the app forgets a device that didn't renew for long.
            await setDevice(
                await addon.pass(pushSender(), state.account),
                true,
            );
            localStorage.removeItem(NEXT);
        })
        .catch(() => undefined);

// On the test network the device's own notes go to the sender, so that a try on a phone can be
// followed. The sender takes them from the accounts listed there only.
export const reportPush = (what: string) => {
    if (!STAGING_MODE || !pushState()) return;
    loadAddon()
        .then(async (addon) => {
            const status = await addon.status().catch((error) => String(error));
            await addon.note(`app: ${what}`);
            await addon.report(
                pushSender(),
                JSON.stringify({ what, status, agent: navigator.userAgent }),
            );
        })
        .catch(() => undefined);
};

// Follows tapped notifications from now on. Set up once: when the app starts with notifications
// on, or when they are switched on.
let listening = false;
const listenForTaps = () => {
    if (listening || !("serviceWorker" in navigator)) return;
    listening = true;
    navigator.serviceWorker.addEventListener("message", (event) => {
        const ask = event.data;
        if (!ask || ask[NAME] != "open" || typeof ask.url != "string") return;
        go(ask.url, typeof ask.tag == "string" ? ask.tag : "");
    });
    navigator.serviceWorker.startMessages();
    const leave = () => {
        if (!going && pushState()) writeLocal(HIDDEN_AT, Date.now());
    };
    window.addEventListener("pagehide", leave);
    document.addEventListener("visibilitychange", () => {
        // A member who switched notifications off meanwhile is left alone.
        if (!pushState()) return;
        if (document.visibilityState != "visible") return leave();
        // The phone takes a tapped notification off its list a moment after the app is in front.
        for (const ms of [0, 1500, 4000]) setTimeout(arrive, ms);
        setTimeout(() => reportPush("back in view"), 6000);
    });
};

// Called once when the app starts with a signed-in member.
export const startPush = () => {
    try {
        sessionStorage.removeItem(TRIED);
    } catch (_) {
        // Switched off.
    }
    const state = pushState();
    if (!state || !pushSender() || !("serviceWorker" in navigator)) return;
    if (state.account != window.principalId) {
        // Another member uses this device now.
        endPush().catch(() => undefined);
        return;
    }
    if (localStorage.getItem(NEXT)) finishRenewal(state);
    listenForTaps();
    for (const ms of [0, 1500, 4000]) setTimeout(arrive, ms);
    offerRenewal(state);
    setTimeout(() => reportPush("opened"), 6000);
};
