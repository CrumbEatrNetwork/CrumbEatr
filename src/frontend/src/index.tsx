import * as React from "react";
import { AuthClient } from "@dfinity/auth-client";
import { Ed25519KeyIdentity } from "@dfinity/identity";
import { createRoot, Root } from "react-dom/client";
import { PostView } from "./post";
import { PostFeed } from "./post_feed";
import { Feed } from "./feed";
import { Thread } from "./thread";
import { Invites } from "./invites";
import { Inbox, markClosedNotifications } from "./inbox";
import { Journal } from "./journal";
import { RealmForm, Realms } from "./realms";
import { Dashboard } from "./dashboard";
import { PostSubmissionForm } from "./new";
import { Profile } from "./profile";
import { Landing } from "./landing";
import { Header } from "./header";
import {
    Unauthorized,
    microSecsSince,
    HeadBar,
    setTitle,
    currentRealm,
    ErrorBoundary,
    DisplayFailed,
    tryDecode,
    userChanged,
    NotFound,
    LoadFailed,
} from "./common";
import { Settings } from "./settings";
import { ApiGenerator } from "./api";
import { IcpWalletOnly, Welcome, WelcomeInvited } from "./wallet";
import { loginStorage, prepareLogin, watchSession } from "./logins";
import { startPush } from "./push";
import { Proposals } from "./proposals";
import { Tokens, TransactionView, TransactionsView } from "./tokens";
import { Whitepaper } from "./whitepaper";
import { Recovery } from "./recovery";
import { MAINNET_MODE, CANISTER_ID } from "./env";
import { Post, PostId, UserFilter, UserId } from "./types";
import { setRealmUI, setUI } from "./theme";
import { Search } from "./search";
import { Distribution } from "./distribution";

const { hash, pathname } = location;

if (!hash && pathname != "/") {
    location.href = `#${pathname}`;
}

const REFRESH_RATE_SECS = 10 * 60;

// People can zoom the page with two fingers. An iPhone lets them do that in any case, but it also
// zooms by itself into a field with small letters as soon as it is tapped, unless the page asks
// it not to.
if (
    /iPad|iPhone|iPod/.test(navigator.platform) ||
    (navigator.platform == "MacIntel" && navigator.maxTouchPoints > 1)
)
    document
        .querySelector('meta[name="viewport"]')
        ?.setAttribute(
            "content",
            "width=device-width, initial-scale=1.0, maximum-scale=1.0",
        );

const parseHash = (): string[] => {
    const parts = window.location.hash.replace("#", "").split("/");
    parts.shift();
    return parts.map((part) => tryDecode(decodeURI, part));
};

const headerRoot = createRoot(document.getElementById("header") as Element);
const footerRoot = createRoot(document.getElementById("footer") as Element);
const stack = document.getElementById("stack") as HTMLElement;
const roots = new Map<Element, Root>();

// Takes a frame off the stack. Its components are unmounted a moment later, so that they can
// clean up after themselves: right now the frame can be in the middle of drawing itself or of
// handling a click.
const removeFrame = (frame: Element) => {
    const root = roots.get(frame);
    roots.delete(frame);
    frame.remove();
    if (root) setTimeout(() => root.unmount(), 0);
};

// Pages slide. A new page comes in from the right. On the way back the page on top slides away to
// the right, and the earlier page is there again beneath it.
// Not at the very start, not for people who asked their device for less motion, and only in
// browsers that can cut off what sticks out to the side for a moment.
// And not when the phone itself slid the page. A finger that starts at the edge of the screen and
// then goes sideways, or that the phone takes away from the page, is the phone's own way back or
// forward; a tap at the edge (the BACK arrow is there) is not.
const canClip =
    typeof CSS != "undefined" && CSS.supports?.("overflow-x", "clip") == true;
const lessMotion = window.matchMedia?.("(prefers-reduced-motion: reduce)");
const EDGE = 30;
// How long a finger that the phone took away stands for the phone's own swipe: a slow one can
// take seconds. The next page change uses it up.
const TAKEN_MS = 10000;
let edgeTouch: { x: number; y: number; at: number } | null = null;
let swiped = 0;
let taken = 0;
document.addEventListener(
    "touchstart",
    (event) => {
        const touch = event.touches[0];
        edgeTouch =
            event.touches.length == 1 &&
            (touch.clientX < EDGE || touch.clientX > window.innerWidth - EDGE)
                ? { x: touch.clientX, y: touch.clientY, at: Date.now() }
                : null;
    },
    { passive: true },
);
document.addEventListener(
    "touchmove",
    (event) => {
        const touch = event.touches[0];
        if (!edgeTouch || !touch) return;
        const sideways = Math.abs(touch.clientX - edgeTouch.x);
        if (sideways > 10 && sideways > Math.abs(touch.clientY - edgeTouch.y))
            swiped = Date.now();
    },
    { passive: true },
);
document.addEventListener("touchend", () => {
    // A swipe that just ended still counts for a moment; a tap never did.
    if (edgeTouch && swiped > edgeTouch.at) swiped = Date.now();
    edgeTouch = null;
});
document.addEventListener("touchcancel", () => {
    if (edgeTouch) taken = Date.now();
    edgeTouch = null;
});
const slides = () => {
    const now = Date.now();
    // A finger that went down at the edge and was never heard of again was taken by the phone too.
    const phone =
        now - taken < TAKEN_MS ||
        (edgeTouch != null && now - edgeTouch.at < TAKEN_MS) ||
        now - swiped < 1500;
    edgeTouch = null;
    taken = 0;
    return (
        canClip &&
        !lessMotion?.matches &&
        !phone &&
        document.visibilityState == "visible"
    );
};

// The pages that count. A page on its way out stays in the stack for a moment.
const livePages = () =>
    Array.from(stack.children as HTMLCollectionOf<HTMLElement>).filter(
        (frame) => !frame.dataset.leaving,
    );

const slideIn = (frame: HTMLElement) => {
    if (!slides()) return;
    stack.classList.add("sliding");
    frame.classList.add("page_in");
    let over = false;
    const done = (event?: AnimationEvent) => {
        if (over || (event && event.target != frame)) return;
        over = true;
        frame.classList.remove("page_in");
        if (!stack.querySelector(":scope > .page_in"))
            stack.classList.remove("sliding");
    };
    frame.addEventListener("animationend", done);
    setTimeout(done, 600);
};

// The page stays where it is on the screen while it slides away: the page beneath can already be
// moved to the place where it was left.
const slideAway = (frame: HTMLElement, box: DOMRect) => {
    if (!slides() || box.width == 0) {
        removeFrame(frame);
        return;
    }
    frame.dataset.leaving = "1";
    frame.style.top = `${box.top}px`;
    frame.style.left = `${box.left}px`;
    frame.style.width = `${box.width}px`;
    frame.classList.remove("page_in");
    frame.classList.add("page_out");
    let over = false;
    const done = (event?: AnimationEvent) => {
        if (over || (event && event.target != frame)) return;
        over = true;
        removeFrame(frame);
    };
    frame.addEventListener("animationend", done);
    setTimeout(done, 500);
};

// The way back can lead to a page that isn't in the stack any more, after a reload for example. It is
// read again then, and the browser moves it, a moment later, to where the old one was left: into
// the middle of a page that is still loading. So the top is asked for once more after that.
const startAtTop = (frame: HTMLElement) => {
    window.scrollTo(0, 0);
    let left = 3;
    const again = () => {
        if (left-- == 0 || livePages().pop() != frame) return;
        if (window.scrollY > 0) window.scrollTo(0, 0);
        requestAnimationFrame(again);
    };
    requestAnimationFrame(again);
};

const renderFrame = (content: React.ReactNode) => {
    // This resets the stack.
    if (location.hash == "#/home") {
        window.resetUI();
        location.href = "#/";
        return;
    }

    const frames = livePages();
    const currentFrame = frames[frames.length - 1];
    const lastFrame = frames[frames.length - 2];

    if (lastFrame && lastFrame.dataset.hash == location.hash) {
        const box = currentFrame.getBoundingClientRect();
        frames.forEach((e) => {
            if (e != currentFrame) e.style.display = "none";
        });
        slideAway(currentFrame, box);
        lastFrame.style.display = "block";
        if (lastFrame.dataset.title) document.title = lastFrame.dataset.title;
        return;
    }
    frames.forEach((e) => (e.style.display = "none"));

    let frame = document.createElement("div");
    frame.dataset.hash = location.hash;
    if (currentFrame) slideIn(frame);
    stack.appendChild(frame);
    // A new page starts at its top, wherever the page before was left. (On the way back the
    // browser brings back the place where a page was left.)
    if (currentFrame) startAtTop(frame);
    const root = createRoot(frame);
    roots.set(frame, root);
    root.render(
        <ErrorBoundary fallback={<DisplayFailed />}>{content}</ErrorBoundary>,
    );
};

// Nothing can be drawn before the settings are here. And without an answer nobody knows whether
// this login has an account: "no answer" isn't "no account".
let accountUnread = false;
const settingsRead = () =>
    Array.isArray((window.backendCache?.config as any)?.reactions);
const startFailed = () =>
    !settingsRead() || (!!window.principalId && !window.user && accountUnread);

// Asks again for what was missing at the start, by itself and on TRY AGAIN, and draws the page
// once everything is here.
let startRetry: any;
let failedStartShown = false;
const retryStart = async () => {
    clearTimeout(startRetry);
    if (startFailed()) {
        if (!settingsRead()) await window.reloadCache();
        if (window.principalId && !window.user) await window.reloadUser();
        clearTimeout(startRetry);
    }
    if (startFailed()) {
        startRetry = setTimeout(retryStart, 10 * 1000);
        return;
    }
    if (failedStartShown) {
        window.resetUI();
        App();
    }
};
window.addEventListener("online", () => {
    if (failedStartShown) retryStart();
});

const App = () => {
    window.lastActivity = new Date();
    const api = window.api;
    const auth = (content: React.ReactNode) =>
        window.principalId ? content : <Unauthorized />;
    const [handler = "", param, param2] = parseHash();
    let subtle = false;
    let content = null;

    // If we're in a realm, but navigate outside of realm routes, reset the UI.
    if (
        currentRealm() &&
        ["#/realm/", "#/feed", "#/post/", "#/thread", "#/new"].every(
            (prefix: string) => !location.hash.startsWith(prefix),
        )
    ) {
        window.realm = "";
        window.uiInitialized = false;
    }

    // The page on top keeps its tab title for the way back.
    const top = livePages().pop();
    if (top) top.dataset.title = document.title;
    // A realm's pages are named after the realm.
    setTitle(
        handler == "realm" && param ? `realm ${param.toUpperCase()}` : handler,
    );
    setUI();
    if (handler == "realm" && param && currentRealm() != param) {
        setRealmUI(param.toUpperCase());
    }

    failedStartShown = startFailed();
    if (failedStartShown) {
        content = (
            <>
                <LoadFailed
                    what={settingsRead() ? "your account" : undefined}
                    retry={retryStart}
                />
                {window.principalId && <IcpWalletOnly />}
            </>
        );
        clearTimeout(startRetry);
        startRetry = setTimeout(retryStart, 10 * 1000);
    } else if (handler == "settings") {
        content = auth(<Settings />);
    } else if (handler == "welcome") {
        subtle = !window.principalId;
        content = window.principalId ? (
            <Settings invite={param} />
        ) : (
            <WelcomeInvited />
        );
    } else if (handler == "wallet" && window.user) {
        // An old address of the page for new people. A member has nothing to do there, and the
        // way back must not lead here again.
        location.replace("#/");
        return;
    } else if (handler == "wallet" || (window.principalId && !window.user)) {
        content = <Welcome />;
    } else if (handler == "post") {
        const id = parseInt(param);
        const version = parseInt(param2);
        subtle = true;
        content = <PostView id={id} version={version} prime={true} />;
    } else if (handler == "reposts") {
        const id = parseInt(param);
        content = (
            <PostFeed
                title={
                    <HeadBar
                        title={
                            <>
                                REPOSTS OF <a href={`#/post/${id}`}>#{id}</a>
                            </>
                        }
                        shareLink={`reposts/${id}`}
                    />
                }
                feedLoader={async () => {
                    const posts = await api.query<Post[]>("posts", [id]);
                    if (posts && posts.length > 0)
                        return await api.query("posts", posts[0].reposts);
                    return [];
                }}
                // They all come at once.
                hasMore={() => false}
            />
        );
    } else if (handler == "edit") {
        const id = parseInt(param);
        content = auth(<PostSubmissionForm id={id} />);
    } else if (handler == "new") {
        subtle = true;
        const postId = parseInt(param2);
        content = auth(
            <PostSubmissionForm repost={isNaN(postId) ? undefined : postId} />,
        );
    } else if (handler == "realms") {
        if (param == "create") content = auth(<RealmForm />);
        else content = <Realms />;
    } else if (handler == "realm") {
        if (param) {
            if (param2 == "edit")
                content = auth(
                    <RealmForm existingName={param.toUpperCase()} />,
                );
            else content = <Landing />;
        } else content = <Realms />;
    } else if (handler == "inbox") {
        content = auth(<Inbox />);
    } else if (handler == "transaction") {
        content = <TransactionView id={parseInt(param)} />;
    } else if (handler == "transactions") {
        content = <TransactionsView icrcAccount={param} prime={true} />;
    } else if (handler == "proposals") {
        content = <Proposals />;
    } else if (handler == "tokens") {
        content = <Tokens />;
    } else if (handler == "whitepaper" || handler == "about") {
        content = <Whitepaper />;
    } else if (handler == "dashboard" || handler == "stats") {
        content = <Dashboard />;
    } else if (handler == "search") {
        content = <Search initQuery={param} />;
    } else if (handler == "distribution") {
        content = <Distribution />;
    } else if (handler == "bookmarks") {
        // The list as it is when the page opens, shown page by page.
        let bookmarks: PostId[] = [];
        const size = window.backendCache.config.feed_page_size;
        content = auth(
            <PostFeed
                useList={true}
                title={<HeadBar title="BOOKMARKS" shareLink="bookmarks" />}
                includeComments={true}
                feedLoader={async (page: number) => {
                    if (page == 0) bookmarks = window.user.bookmarks;
                    return await api.query(
                        "posts",
                        bookmarks.slice(page * size, (page + 1) * size),
                    );
                }}
                hasMore={(page) => (page + 1) * size < bookmarks.length}
            />,
        );
    } else if (handler == "invites") {
        content = auth(<Invites />);
    } else if (handler == "feed") {
        // An address without a tag has no feed.
        const params = (param || "")
            .split(/\+/)
            .map((tag) => tryDecode(decodeURIComponent, tag));
        content = param ? <Feed params={params} /> : <NotFound />;
    } else if (handler == "thread") {
        content = <Thread id={parseInt(param)} />;
    } else if (handler == "posts") {
        const title = "ALL NEW POSTS";
        content = (
            <PostFeed
                refreshRateSecs={60}
                title={<HeadBar title={title} shareLink="posts" />}
                byId={true}
                feedLoader={async (page: number, offset: PostId) => {
                    setTitle(title);
                    return await window.api.query(
                        "last_posts",
                        "",
                        page,
                        offset,
                        false,
                    );
                }}
            />
        );
    } else if (handler == "user") {
        setTitle(`profile: @${param}`);
        content = <Profile handle={param} />;
    } else if (handler == "journal") {
        setTitle(`${param}'s journal`);
        subtle = true;
        content = <Journal handle={param} />;
    } else {
        content = <Landing />;
    }

    headerRoot.render(
        <React.StrictMode>
            <Header subtle={subtle} route={window.location.hash} />
        </React.StrictMode>,
    );
    renderFrame(<React.StrictMode>{content}</React.StrictMode>);
};

// Not every read arrives, for example on a phone that just woke up.
let cacheRetry: any;

// Reads the data all pages need. What can't be read keeps its last value: one missing answer
// must not empty the names, the realms and the settings of a page that had them already.
const reloadCache = async () => {
    window.backendCache = window.backendCache || { users: [], recent_tags: [] };
    const [users, recent_tags, stats, config, realms] = await Promise.all([
        window.api.query<[UserId, string, number][]>("users"),
        window.api.query<[string, any][]>("recent_tags", "", 500),
        window.api.query<any>("stats"),
        window.api.query<any>("config"),
        window.api.query<{ [key: string]: [string, boolean, UserFilter] }>(
            "realms_data",
        ),
    ]);
    const known = (window.backendCache || {}) as any;
    const filled = (value: any) =>
        value && !Array.isArray(value) ? value : undefined;

    window.backendCache = {
        users: users
            ? users.reduce((acc, [id, name]) => {
                  acc[id] = name;
                  return acc;
              }, {} as any)
            : filled(known.users) || {},
        rewards: users
            ? users.reduce((acc, [id, _, karma]) => {
                  acc[id] = karma;
                  return acc;
              }, {} as any)
            : filled(known.rewards) || {},
        recent_tags: recent_tags
            ? recent_tags.map(([tag, _]) => tag)
            : known.recent_tags || [],
        realms_data: realms || known.realms_data || {},
        // Never empty: pages read single values of both.
        stats: stats || known.stats || { last_upgrade: 0 },
        config: config || known.config || { name: "CrumbEatr" },
    };
    window.resetUI = () => {
        window.uiInitialized = false;
        const frames = Array.from(stack.children);
        frames.forEach(removeFrame);
    };
    // Only numbers that were really read can tell about a new version.
    if (stats) {
        const upgrade = stats.last_upgrade || 0;
        if (window.lastSavedUpgrade == 0) {
            window.lastSavedUpgrade = upgrade;
        } else if (window.lastSavedUpgrade != upgrade) {
            window.lastSavedUpgrade = upgrade;
            const banner = document.getElementById(
                "upgrade_banner",
            ) as HTMLElement;
            banner.innerHTML =
                "New app version is available! Click me to reload.";
            banner.onclick = () => {
                banner.innerHTML = "RELOADING...";
                setTimeout(() => location.reload(), 100);
            };
            banner.style.display = "block";
        }
    }
    // What is missing is asked for again soon, not only at the next regular refresh.
    clearTimeout(cacheRetry);
    if (!users || !recent_tags || !stats || !config || !realms)
        cacheRetry = setTimeout(reloadCache, 30 * 1000);
};

// The fonts are asked for as soon as the start screen has been drawn, not when the first words need
// them, and not earlier either: some browsers show nothing at all while a font is on its way.
const fontsReady = new Promise<void>((done) => {
    if (!document.fonts?.load) return done();
    const load = () =>
        Promise.all(
            ["Sora", "Lexend", "Lexend Names"].flatMap((name) => [
                document.fonts.load(`1em "${name}"`),
                document.fonts.load(`bold 1em "${name}"`),
            ]),
        )
            .catch(() => {})
            .then(() => done());
    requestAnimationFrame(() => setTimeout(load));
});
// How long the first page waits for them at most, once everything else is here.
const FONTS_WAIT_MS = 1000;

AuthClient.create({
    storage: loginStorage(),
    idleOptions: { disableIdle: true },
}).then(async (authClient) => {
    window.authClient = authClient;
    let identity;
    if (await authClient.isAuthenticated()) {
        identity = authClient.getIdentity();
    } else if (!MAINNET_MODE) {
        // The password login only exists in development.
        const serializedIdentity = localStorage.getItem("IDENTITY");
        if (serializedIdentity) {
            identity = Ed25519KeyIdentity.fromJSON(serializedIdentity);
        }
    }
    const api = ApiGenerator(MAINNET_MODE, CANISTER_ID, identity);
    if (identity) {
        window.principalId = identity.getPrincipal().toString();
        watchSession();
    }
    window.api = api;

    /*
     *  RECOVERY SHORTCUT
     */
    if (window.location.href.includes("recovery")) {
        document.getElementById("logo_container")?.remove();
        renderFrame(<React.StrictMode>{<Recovery />}</React.StrictMode>);
        window.user = await api.query<any>("user", []);
        return;
    }

    window.lastSavedUpgrade = 0;
    window.lastVisit = BigInt(0);
    window.mainnet_api = ApiGenerator(true, CANISTER_ID, identity);
    window.reloadCache = reloadCache;
    window.setUI = setUI;
    await reloadCache();

    if (api) {
        window.reloadUser = async () => {
            const answer = await api.read<any>("user", []);
            accountUnread = !answer && !window.user;
            let data = answer?.value;
            if (data) {
                markClosedNotifications(data);
                window.user = data;
                window.user.realms.reverse();
                if (600000 < microSecsSince(window.user.last_activity)) {
                    window.lastVisit = window.user.last_activity;
                    api.call("update_last_activity");
                } else if (window.lastVisit == BigInt(0))
                    window.lastVisit = window.user.last_activity;
                userChanged();
            }
        };
        setInterval(async () => {
            await window.reloadUser();
            await reloadCache();
        }, REFRESH_RATE_SECS * 1000);
        await window.reloadUser();
        if (window.user) startPush();
    }
    // Nobody is signed in: a device that had notifications on gets ready to renew them together
    // with the next sign-in.
    if (!window.principalId) prepareLogin();
    await Promise.race([
        fontsReady,
        new Promise((done) => setTimeout(done, FONTS_WAIT_MS)),
    ]);
    updateDoc();
    App();

    footerRoot.render(
        <React.StrictMode>
            <Footer />
        </React.StrictMode>,
    );
});

const Footer = ({}) => (
    <footer className="small_text text_centered vertically_spaced">
        <>
            &#10045; <a href="#/post/0">2025</a>
            <span className="left_half_spaced right_half_spaced">&middot;</span>
            <a href={location.origin}>{location.host.toLowerCase()}</a>
        </>
    </footer>
);

const updateDoc = () => {
    document.getElementById("logo_container")?.remove();
    const scroll_up_button = document.createElement("div");
    scroll_up_button.id = "scroll_up_button";
    scroll_up_button.innerHTML = "<span>&#9650;</span>";
    document.body.appendChild(scroll_up_button);
    window.scrollUpButton = document.getElementById(
        "scroll_up_button",
    ) as HTMLElement;
    window.scrollUpButton.style.display = "none";
    window.scrollUpButton.onclick = () =>
        window.scrollTo({ top: 0, behavior: "smooth" });
    window.scrollUpButton.className = "clickable action";
    window.addEventListener("scroll", () => {
        window.lastActivity = new Date();
        window.scrollUpButton.style.display =
            window.scrollY > 1500 ? "flex" : "none";
        const h = document.documentElement,
            b = document.body,
            st = "scrollTop",
            sh = "scrollHeight";

        const percent =
            ((h[st] || b[st]) / ((h[sh] || b[sh]) - h.clientHeight)) * 100;
        if (percent > 60) {
            const visibleFrame = livePages().pop();
            const pageFlipper = visibleFrame?.getElementsByClassName(
                "pageFlipper",
            )[0] as unknown as HTMLButtonElement;
            if (pageFlipper) pageFlipper.click();
        }
    });
    window.addEventListener("keyup", () => {
        window.lastActivity = new Date();
        window.scrollUpButton.style.display = "none";
    });
    window.addEventListener("popstate", () => {
        let preview = document.getElementById("preview");
        if (preview) preview.style.display = "none";
        App();
    });
};
