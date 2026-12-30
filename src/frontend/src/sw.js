// Notifications on a member's device. This one file is served as /sw.js and is two things:
// the background script the browser wakes for a push, and, loaded into the settings page, the steps
// that switch notifications on. It signs in to Internet Identity under its own names in the
// browser's storage, so the app's normal sign-in is not touched.
import { AuthClient, IdbCredentialStorage } from "@icp-sdk/auth/client";
import { Actor, HttpAgent } from "@icp-sdk/core/agent";
import { Principal } from "@icp-sdk/core/principal";
import { Signer } from "@icp-sdk/signer";

const NAME = "ce-push";
const HOST = "https://icp-api.io";
const INBOX = "/#/inbox";
const DAY = 24 * 3600 * 1000;
// How long the sign-in for notifications lasts; Internet Identity allows no more.
const SIGN_IN_DAYS = 30;
// In a sign-in for both the app and notifications: how long the app's finished sign-in waits for
// the other one to be stored.
const STORE_PATIENCE = 15000;

const inWorker =
    typeof ServiceWorkerGlobalScope !== "undefined" &&
    self instanceof ServiceWorkerGlobalScope;

// The address the app's accounts are made for at Internet Identity, and where the library opens
// Internet Identity's window.
const DERIVATION_ORIGIN = `https://${process.env.CANISTER_ID}.ic0.app`;
const II_ORIGIN = "https://id.ai";

const authClient = new AuthClient({
    derivationOrigin: DERIVATION_ORIGIN,
    namespace: NAME,
    credentialStorage: new IdbCredentialStorage({ dbName: `${NAME}-auth` }),
});

// A small store both sides share. The app's own code reads it as well (push.ts).
const store = (mode, run) =>
    new Promise((resolve, reject) => {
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
                    resolve(request && request.result);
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
const getState = (key) =>
    store("readonly", (kv) => kv.get(key)).catch(() => undefined);
const setState = (key, value) =>
    store("readwrite", (kv) => kv.put(value, key)).catch(() => undefined);
const dropState = (key) =>
    store("readwrite", (kv) => kv.delete(key)).catch(() => undefined);
const clearState = () =>
    store("readwrite", (kv) => kv.clear()).catch(() => undefined);
// One more entry on a short list, in one step, so that two pushes can't lose one.
const append = (key, entry, keep) =>
    store("readwrite", (kv) => {
        const get = kv.get(key);
        get.onsuccess = () =>
            kv.put(
                [...(Array.isArray(get.result) ? get.result : []), entry].slice(
                    -keep,
                ),
                key,
            );
    }).catch(() => undefined);

const describe = (error) =>
    `${(error && error.name) || "Error"}: ${String(
        (error && error.message) || error,
    ).slice(0, 200)}`;
const within = (promise, ms) =>
    Promise.race([
        promise,
        new Promise((_, reject) =>
            setTimeout(
                () => reject(new Error(`no answer within ${ms / 1000} s`)),
                ms,
            ),
        ),
    ]);
// What happened lately, kept on the device. It helps to find out why a notification did not show.
const note = (text) =>
    append("log", `${new Date().toISOString().slice(5, 19)} ${text}`, 60);

// The pass: 32 random bytes in plain storage. A locked phone at times keeps the sign-in's keys
// from the background script; with the pass it can still ask who did what. The canister that sends
// the notifications only ever knows its hash.
const isPass = (value) => value instanceof Uint8Array && value.length === 32;

if (inWorker) {
    self.addEventListener("install", () => self.skipWaiting());
    self.addEventListener("activate", (event) =>
        event.waitUntil(self.clients.claim()),
    );

    // The sentences are made here. From the sender only a known kind, a plain name, a line of
    // text and a place inside the app are used, and a notification shows text as text.
    const SENTENCES = {
        reply: (name) => `${name} replied to your post`,
        mention: (name) => `${name} mentioned you`,
        follow: (name) => `${name} followed you`,
    };
    // Where a tap leads: a place inside the app, or else the inbox. Only the place is taken from
    // what arrived, never the address in front of it: the app answers at more than one address,
    // and a tap stays at the one this device uses.
    const inside = (address) => {
        const inbox = new URL(INBOX, self.registration.scope).href;
        if (typeof address !== "string") return inbox;
        try {
            const url = new URL(address, self.registration.scope);
            return url.pathname === "/" && url.hash.startsWith("#/")
                ? new URL(`/${url.hash}`, self.registration.scope).href
                : inbox;
        } catch (_) {
            return inbox;
        }
    };
    const shortAnswer = async () => {
        const [pass, sender, shown] = await Promise.all([
            getState("pass"),
            getState("sender"),
            getState("answered"),
        ]);
        if (!isPass(pass)) return { why: "no pass on this device" };
        if (typeof sender !== "string") return { why: "no sender known" };
        const agent = await HttpAgent.create({ host: HOST });
        const actor = Actor.createActor(
            ({ IDL }) =>
                IDL.Service({
                    short_answer: IDL.Func(
                        [IDL.Vec(IDL.Nat8)],
                        [
                            IDL.Vec(
                                IDL.Record({
                                    at: IDL.Nat64,
                                    kind: IDL.Text,
                                    name: IDL.Text,
                                    text: IDL.Text,
                                    url: IDL.Text,
                                }),
                            ),
                        ],
                        ["query"],
                    ),
                }),
            { agent, canisterId: Principal.fromText(sender) },
        );
        const list = await actor.short_answer(pass);
        if (!Array.isArray(list) || !list.length)
            return { why: "the sender had nothing fresh" };
        // The list starts with the newest. The newest one not shown this way yet is taken.
        const seen = Array.isArray(shown) ? shown : [];
        const one =
            list.find((entry) => !seen.includes(String(entry.at))) || list[0];
        if (!Object.prototype.hasOwnProperty.call(SENTENCES, one.kind))
            return { why: "a kind this version doesn't know" };
        const name =
            typeof one.name === "string" && /^[A-Za-z0-9]{1,32}$/.test(one.name)
                ? one.name
                : "Someone";
        const text =
            typeof one.text === "string"
                ? one.text.replace(/\s+/g, " ").trim().slice(0, 140)
                : "";
        await append("answered", String(one.at), 24);
        return { title: SENTENCES[one.kind](name), text, url: inside(one.url) };
    };

    self.addEventListener("push", (event) => {
        event.waitUntil(
            (async () => {
                const inbox = new URL(INBOX, self.registration.scope).href;
                let payload, failure;
                try {
                    payload = await within(
                        authClient.fetchNotificationPayload(event),
                        15000,
                    );
                } catch (error) {
                    failure = describe(error);
                }
                const data = payload && payload.options.data;
                if (data && data.dismissed) return;
                // The notification itself, or an older one the library shows again in its place.
                if (data && data.id !== undefined) {
                    await self.registration.showNotification(payload.title, {
                        ...payload.options,
                    });
                    if (!payload.options.silent)
                        await append(
                            "shown",
                            {
                                tag: payload.options.tag || "",
                                url: inside(data.url),
                                at: Date.now(),
                            },
                            12,
                        );
                    return;
                }
                // It could not be read with the sign-in. Something is shown all the same: a phone
                // counts the pushes that show nothing and takes the subscription away after a few.
                // First the short answer, then a line that only says that something arrived.
                const short = await within(shortAnswer(), 6000).catch(
                    (error) => ({ why: describe(error) }),
                );
                const tag = `${NAME}-${Date.now()}`;
                const url = short.url || inbox;
                await self.registration.showNotification(
                    short.title || "New notification",
                    {
                        ...(short.text ? { body: short.text } : {}),
                        tag,
                        data: { url },
                    },
                );
                await Promise.all([
                    append("shown", { tag, url, at: Date.now() }, 12),
                    note(
                        `not read the normal way (${failure || "nothing to show"}), ` +
                            (short.title
                                ? "short answer shown"
                                : `no short answer (${short.why})`),
                    ),
                ]);
            })(),
        );
    });

    self.addEventListener("notificationclick", (event) => {
        // The report starts at once and is waited for last: a tap allows opening or focusing a
        // window only for a moment.
        const reported = authClient
            .markNotificationOpened(event)
            .catch(() => undefined);
        const tag = event.notification.tag || "";
        const data = event.notification.data;
        const url = inside(data && data.url);
        // Left for the page as well: a page that was asleep can miss the message below, and a
        // freshly started app can come up on its start page.
        const left = setState("tap", { url, tag, at: Date.now() });
        event.notification.close();
        event.waitUntil(
            (async () => {
                let tabs = [];
                try {
                    tabs = await self.clients.matchAll({
                        type: "window",
                        includeUncontrolled: true,
                    });
                } catch (_) {
                    // No list: a new window is opened.
                }
                if (tabs.length) {
                    const tab =
                        tabs.find((one) => one.focused) ||
                        tabs.find((one) => one.visibilityState === "visible") ||
                        tabs[0];
                    await tab.focus().catch(() => undefined);
                    // The open page moves itself: a background script can't steer it on every phone.
                    tab.postMessage({ [NAME]: "open", url, tag });
                } else {
                    await self.clients.openWindow(url).catch(() => undefined);
                }
                await left;
                await reported;
            })(),
        );
    });

    self.addEventListener("pushsubscriptionchange", (event) => {
        event.waitUntil(
            authClient.subscribeToNotifications({ interactive: false }),
        );
    });
} else if (typeof window !== "undefined") {
    const installed =
        navigator.standalone === true ||
        matchMedia("(display-mode: standalone)").matches;
    const canPush =
        "serviceWorker" in navigator &&
        "PushManager" in window &&
        "Notification" in window;
    // On an iPhone or iPad notifications only exist for an app on the Home Screen.
    const isIOS =
        /iPhone|iPad|iPod/.test(navigator.userAgent) ||
        (/Macintosh/.test(navigator.userAgent) && navigator.maxTouchPoints > 1);
    const nanoseconds = (dayCount) =>
        BigInt(Math.round(dayCount * DAY)) * 1_000_000n;
    const hex = (bytes) =>
        Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join(
            "",
        );
    const hashOf = async (pass) =>
        hex(new Uint8Array(await crypto.subtle.digest("SHA-256", pass)));
    const worker = () =>
        navigator.serviceWorker
            .register("/sw.js")
            .then(() => navigator.serviceWorker.ready);

    const account = () =>
        authClient.isAuthenticated()
            ? authClient
                  .getIdentity()
                  .then((identity) => identity.getPrincipal().toText())
            : Promise.resolve(null);

    // A way for one more request into the window the library has just opened at Internet Identity.
    // It sends no "are you there" messages of its own: two such loops on one window flood each
    // other. The library's keep the window listening, and the way is open once the window has
    // answered them. Answers are only taken from that window and from Internet Identity's address,
    // and the window is never closed from here: it is the library's.
    const sameWindow = (signInWindow) => {
        const listeners = new Set();
        let closed = false;
        const fromWindow = (message) =>
            message.source === signInWindow &&
            message.origin === II_ORIGIN &&
            !!message.data &&
            typeof message.data == "object" &&
            message.data.jsonrpc === "2.0";
        const channel = {
            get closed() {
                return closed || signInWindow.closed;
            },
            addEventListener: (event, listener) => {
                if (event == "close") {
                    listeners.add(listener);
                    return () => listeners.delete(listener);
                }
                const onMessage = (message) => {
                    if (
                        fromWindow(message) &&
                        ("result" in message.data || "error" in message.data)
                    )
                        listener(message.data);
                };
                window.addEventListener("message", onMessage);
                return () => window.removeEventListener("message", onMessage);
            },
            send: (request) =>
                Promise.resolve(request).then((resolved) => {
                    if (channel.closed)
                        throw new Error("the sign-in window is closed");
                    signInWindow.postMessage(resolved, II_ORIGIN);
                }),
            close: () => {
                if (!closed) {
                    closed = true;
                    for (const listener of listeners) listener();
                }
                return Promise.resolve();
            },
        };
        const watch = setInterval(() => {
            if (!signInWindow.closed) return;
            clearInterval(watch);
            channel.close();
        }, 300);
        return {
            establishChannel: () =>
                new Promise((resolve, reject) => {
                    const stop = () => {
                        window.removeEventListener("message", onMessage);
                        listeners.delete(gone);
                    };
                    const onMessage = (message) => {
                        if (
                            !fromWindow(message) ||
                            message.data.result !== "ready"
                        )
                            return;
                        stop();
                        resolve(channel);
                    };
                    const gone = () => {
                        stop();
                        reject(new Error("the sign-in window was closed"));
                    };
                    window.addEventListener("message", onMessage);
                    listeners.add(gone);
                }),
        };
    };

    window.cePush = {
        // What this device and Internet Identity say right now.
        status: async () => {
            const out = {
                canPush,
                mustInstall: isIOS && !installed,
                // A Home Screen icon from before the app said that it can be installed.
                oldIcon: isIOS && installed && !canPush,
                permission:
                    "Notification" in window
                        ? Notification.permission
                        : "unavailable",
                account: await account().catch(() => null),
                allowed: false,
                device: "not-subscribed",
                elsewhere: false,
            };
            if (!out.account || !canPush) return out;
            out.allowed = await authClient
                .getNotificationConsentStatus()
                .then((status) => status.granted);
            out.device = await authClient.getDeviceNotificationStatus();
            out.elsewhere = await authClient
                .getSameDeviceLinkStatus()
                .then((status) => status === "other-path-may-deliver")
                .catch(() => false);
            return out;
        },
        // The account this device is signed in with for notifications, if any. Asks nobody.
        account: () => account().catch(() => null),
        // Step 1, from a tap: sign in for notifications and allow them at Internet Identity. Answers
        // the account that signed in. `lifetimeDays` is only ever set by a test.
        allow: (lifetimeDays) => {
            const lifetime = nanoseconds(lifetimeDays || SIGN_IN_DAYS);
            const asked = Promise.all([
                authClient.signIn({
                    maxTimeToLive: lifetime,
                    maxTimeToIdle: lifetime,
                }),
                authClient.requestNotificationConsent(),
            ]);
            // Registered meanwhile, so that step 2 finds the background script running.
            const registered = canPush ? worker() : Promise.resolve();
            return asked.then(async ([, consent]) => {
                await registered;
                return {
                    account: await account(),
                    allowed: consent.granted,
                    until: Date.now() + (lifetimeDays || SIGN_IN_DAYS) * DAY,
                };
            });
        },
        // The monthly sign-in on a device that has notifications on, from a tap: one visit to
        // Internet Identity renews the sign-in for notifications and brings the app's own sign-in
        // for `loginKey`, the public key of the app's login key. Answers what came back of each;
        // `login` is the app's sign-in the way its sign-in library stores one. Throws at once when
        // no window could be opened. The two lifetimes are only ever set by a test.
        both: (loginKey, lifetimeDays, loginDays) => {
            const lifetime = nanoseconds(lifetimeDays || SIGN_IN_DAYS);
            const began = Date.now();
            // The library opens the window for its requests. Which window that is, is learnt by
            // looking at what `open` answers during this one step.
            const open = window.open;
            let signInWindow = null;
            window.open = function (...args) {
                signInWindow = open.apply(window, args);
                return signInWindow;
            };
            let session;
            try {
                session = authClient.signIn({
                    maxTimeToLive: lifetime,
                    maxTimeToIdle: lifetime,
                });
                // Asked for one reason: Internet Identity answers it after both sign-ins, and
                // the library keeps its window open as long as an answer is missing.
                authClient.requestNotificationConsent().catch(() => undefined);
            } finally {
                window.open = open;
            }
            if (!signInWindow) {
                session.catch(() => undefined);
                throw new Error("no sign-in window was opened");
            }
            const login = new Signer({
                transport: sameWindow(signInWindow),
                derivationOrigin: DERIVATION_ORIGIN,
                autoCloseTransportChannel: false,
            }).requestDelegation({
                publicKey: { toDer: () => loginKey },
                maxTimeToLive: nanoseconds(loginDays || SIGN_IN_DAYS),
            });
            const registered = canPush
                ? worker().catch(() => undefined)
                : Promise.resolve();
            const answer = (asked) =>
                asked.then(
                    (value) => ({ value, after: Date.now() - began }),
                    (reason) => ({ reason, after: Date.now() - began }),
                );
            const forPush = answer(session);
            return answer(login).then(async (app) => {
                // Internet Identity answers the sign-in for notifications before the app's, and
                // the library then stores it. A member whose sign-in for the app is here is not
                // kept waiting long for that.
                const push = await ("value" in app
                    ? answer(within(session, STORE_PATIENCE))
                    : forPush);
                // Both are answered. The window goes, and the question that held it open with
                // it: once the app has started, it is asked without a window (`renewed`).
                try {
                    signInWindow.close();
                } catch (_) {
                    // Gone already.
                }
                await registered;
                const out = {
                    account: null,
                    until: 0,
                    login: null,
                    loginAccount: null,
                };
                if ("value" in push) {
                    out.account = await account().catch(() => null);
                    out.until =
                        Date.now() + (lifetimeDays || SIGN_IN_DAYS) * DAY;
                }
                // The app's sign-in library only knows sign-ins without limits on what they
                // may do.
                const whole =
                    "value" in app &&
                    app.value.delegations.every(
                        ({ delegation }) =>
                            delegation.permissions === undefined,
                    );
                if (whole) {
                    out.login = app.value.toJSON();
                    out.loginAccount = Principal.selfAuthenticating(
                        new Uint8Array(app.value.publicKey),
                    ).toText();
                }
                const told = (part, ok) =>
                    ok
                        ? `after ${(part.after / 1000).toFixed(1)} s`
                        : `none (${"value" in part ? "limited" : describe(part.reason)})`;
                await note(
                    `one sign-in for both: the app's ${told(app, whole)}, for notifications ${told(push, "value" in push)}`,
                );
                return out;
            });
        },
        // After a sign-in that renewed notifications too, once the app has started. Without a
        // window: asks Internet Identity whether they are still allowed, and puts this device's
        // subscription back where it is missing.
        renewed: async () => {
            const out = {
                account: await account().catch(() => null),
                allowed: false,
                device: "not-subscribed",
            };
            if (!out.account || !canPush) return out;
            out.allowed = await authClient
                .getNotificationConsentStatus()
                .then((status) => status.granted);
            if (!out.allowed) return out;
            await worker();
            await authClient
                .subscribeToNotifications({ interactive: false })
                .catch(() => undefined);
            out.device = await authClient.getDeviceNotificationStatus();
            return out;
        },
        // Step 2, from a tap: ask this device's permission and subscribe it.
        subscribe: () => authClient.subscribeToNotifications(),
        // Optional, from a tap: stop a second copy arriving through Internet Identity's own app.
        onlyHere: () => authClient.requestSameDeviceLink(),
        // The device's pass, made once for an account. Answers its hash, which the app registers.
        // A pass speaks for one account only: another member on this device gets a new one.
        pass: async (sender, account) => {
            Principal.fromText(sender);
            let [pass, owner] = await Promise.all([
                getState("pass"),
                getState("pass-of"),
            ]);
            if (!isPass(pass) || owner !== account) {
                pass = crypto.getRandomValues(new Uint8Array(32));
                await setState("pass", pass);
                await setState("pass-of", account);
                if (!isPass(await getState("pass")))
                    throw new Error("this device could not store its pass");
            }
            await setState("sender", sender);
            return hashOf(pass);
        },
        passHash: async () => {
            const pass = await getState("pass");
            return isPass(pass) ? hashOf(pass) : null;
        },
        // Ends everything on this device. The app tells the sender to forget the pass.
        off: async () => {
            // What this device kept goes first: that needs no network.
            await clearState();
            // Signing out takes the sign-in off this device at once, whatever the network does.
            // At Internet Identity it takes this device's subscription away and ends the sign-in.
            // The device is not marked as switched off there first: Internet Identity would ask
            // about that at the member's next sign-in.
            await within(authClient.signOut(), 10000).catch(() => undefined);
            // The browser's own subscription goes as well. Once the sign-in has ended, nothing
            // else removes it.
            if (canPush)
                await within(
                    navigator.serviceWorker
                        .getRegistration()
                        .then(
                            (registration) =>
                                registration &&
                                registration.pushManager.getSubscription(),
                        )
                        .then(
                            (subscription) =>
                                subscription && subscription.unsubscribe(),
                        ),
                    5000,
                ).catch(() => undefined);
        },
        log: () =>
            getState("log").then((log) => (Array.isArray(log) ? log : [])),
        note,
        // Hands what this device noted to the sender, which only takes it from the few accounts
        // that try a new version. The app calls it on the test network only.
        report: async (sender, text) => {
            const agent = await HttpAgent.create({
                identity: await authClient.getIdentity(),
                host: HOST,
            });
            const actor = Actor.createActor(
                ({ IDL }) =>
                    IDL.Service({ report: IDL.Func([IDL.Text], [], []) }),
                { agent, canisterId: Principal.fromText(sender) },
            );
            const log = (await getState("log")) || [];
            await actor.report(
                `${new Date().toISOString()} ${text}\n${log.join("\n")}`.slice(
                    0,
                    12000,
                ),
            );
        },
    };
}
