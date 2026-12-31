import * as React from "react";
import {
    CarretDown,
    Clipboard,
    ClipboardCheck,
    Close,
    Flag,
    Menu,
    Share,
} from "./icons";
import { loadFile } from "./form";
import { MAINNET_MODE } from "./env";
import { Post, PostId, Report, User, UserFilter, UserId } from "./types";
import { createRoot } from "react-dom/client";
import { Principal } from "@dfinity/principal";
import { getCrc32 } from "@dfinity/principal/lib/esm/utils/getCrc";
import { sha224 } from "@dfinity/principal/lib/esm/utils/sha224";
import { IcrcAccount } from "@dfinity/ledger-icrc";
import { Content } from "./content";
import { showDone, showError, showImportant, showNote } from "./notice";

export const USD_PER_XDR = 1.36;

export const MAX_POST_SIZE_BYTES = Math.ceil(1024 * 1024 * 1.9);

// One message to the app carries about 2 MB. A new post sends its pictures one by one, a comment
// and an edit go in a single message. Says whether these parts fit into one, and tells the member
// if they don't: such a message would never arrive.
export const fitsOneMessage = (
    what: "comment" | "edit",
    texts: string[],
    blobs: [string, Uint8Array][],
) => {
    const encoder = new TextEncoder();
    const size =
        texts.reduce((sum, text) => sum + encoder.encode(text).length, 0) +
        blobs.reduce((sum, [_, blob]) => sum + blob.length, 0);
    if (size <= MAX_POST_SIZE_BYTES) return true;
    const megabytes = (bytes: number) => (bytes / (1024 * 1024)).toFixed(1);
    showNote(
        `These pictures are too large for one ${what}: ${megabytes(size)} MB, and ${megabytes(MAX_POST_SIZE_BYTES)} MB can be sent at once. ` +
            (what == "comment"
                ? "Please take one out and send it in a second comment."
                : "Please take one out, save, and add it in a second edit."),
    );
    return false;
};

export const percentage = (n: number | BigInt, total: number) => {
    let p = Math.ceil((Number(n) / (total || 1)) * 10000) / 100;
    return `${p}%`;
};

export const RealmList = ({
    ids = [],
    classNameArg,
}: {
    ids?: string[];
    classNameArg?: string;
}) => (
    <div
        className={`row_container ${classNameArg || ""}`}
        style={{ alignItems: "center" }}
    >
        {ids.map((name) => (
            <RealmSpan
                key={name}
                name={name}
                classNameArg="clickable padded_rounded right_half_spaced top_half_spaced"
            />
        ))}
    </div>
);

export const hex = (arr: ArrayLike<number>) =>
    Array.from(arr, (byte) =>
        ("0" + (byte & 0xff).toString(16)).slice(-2),
    ).join("");

// Shows an error message if a call failed.
export const failed = (result: any): boolean => {
    if (result && !("Err" in result)) return false;
    showError(result?.Err || "The result is missing");
    return true;
};

// One tap on a switch (follow, mute, block, bookmark): the call, the message if it was refused, and
// the account read again. Says whether the switch was turned. The account is read after a refusal
// too: a call without an answer could still have been carried out.
export const switchCall = async (method: string, ...args: unknown[]) => {
    const result: any = await window.api.call<any>(method, ...args);
    const error = result?.Err;
    if (error != undefined) showError(error);
    await window.reloadUser();
    return error == undefined;
};

// Returns the URLs of all images in the markdown text that are not stored by us. This has to be
// exactly the same algorithm as `external_images` in the backend, because it determines the costs of
// a post. Hence we only show images returned by this function.
export const externalImages = (body: string): string[] => {
    const whitespace = " \t\n\r";
    const urls = new Set<string>();
    let pos = 0;
    while ((pos = body.indexOf("![", pos)) >= 0) {
        pos = body.indexOf("](", pos + 2);
        if (pos < 0) break;
        pos += 2;
        while (pos < body.length && whitespace.includes(body[pos])) pos++;
        const bracketed = body[pos] == "<";
        if (bracketed) pos++;
        const start = pos;
        for (let depth = 0; pos < body.length; pos++) {
            const char = body[pos];
            if (bracketed) {
                if (char == ">" || char == "\n") break;
            } else {
                if (whitespace.includes(char)) break;
                if (char == ")" && depth == 0) break;
                if (char == "(") depth++;
                if (char == ")") depth--;
            }
        }
        const url = body.slice(start, pos);
        if (url.match(/^https?:\/\//i)) urls.add(url);
    }
    return Array.from(urls);
};

// Images from this host are free, see `paid_images` in the backend.
const freeImageHost = /^([a-z0-9.-]*\.)?tenor\.com$/i;

export const paidImages = (urls: string[]) =>
    urls.filter(
        (url) => !url.split("://")[1].split("/")[0].match(freeImageHost),
    );

/// Returns the address of the main ICP account of a principal.
export const icpAccount = (principal: Principal) => {
    const hash = sha224(
        new Uint8Array([
            ...new TextEncoder().encode("\x0Aaccount-id"),
            ...principal.toUint8Array(),
            // the default subaccount
            ...new Uint8Array(32),
        ]).buffer,
    );
    const checksum = getCrc32(hash.slice().buffer);
    return checksum.toString(16).padStart(8, "0") + hex(hash);
};

export const MoreButton = ({ callback }: { callback: () => Promise<any> }) => (
    <div style={{ display: "flex", justifyContent: "center" }}>
        <ButtonWithLoading
            classNameArg="top_spaced"
            onClick={callback}
            label="MORE"
        />
    </div>
);

export const getRealmsData = (id: string) =>
    window.backendCache.realms_data[id] || ["#ffffff", false, {}];

export const FileUploadInput = ({
    classNameArg,
    callback,
}: {
    classNameArg?: string;
    callback: (arg: Uint8Array) => void;
}) => (
    <input
        type="file"
        className={classNameArg}
        onChange={async (ev) => {
            const files = (
                (ev as unknown as DragEvent).dataTransfer || ev.target
            )?.files;
            if (!files) return;
            const file = files[0];
            const content = new Uint8Array(await loadFile(file));
            if (content.byteLength > MAX_POST_SIZE_BYTES) {
                showError(
                    `The binary cannot be larger than ${MAX_POST_SIZE_BYTES} bytes.`,
                );
                return;
            }
            callback(content);
        }}
    />
);

export const microSecsSince = (timestamp: BigInt) =>
    Number(new Date()) - Number(timestamp) / 1000000;

export const hoursTillNext = (interval: number, last: BigInt) =>
    Math.ceil(interval / 1000000 / 3600000 - microSecsSince(last) / 3600000);

export const commaSeparated = (items: (JSX.Element | string)[] = []) =>
    items.length == 0 ? [] : interleaved(items, <span>, </span>);

export const interleaved = (
    items: (JSX.Element | string)[],
    link: JSX.Element,
) =>
    items.reduce((prev, curr) => (
        <>
            {prev}
            {link}
            {curr}
        </>
    ));

// Sent on `window` when the data of the signed-in user changed: after it was read again, or
// when the page changed its own copy.
export const USER_CHANGED = "user_changed";

export const userChanged = () => window.dispatchEvent(new Event(USER_CHANGED));

export const NotFound = () => (
    <div className="text_centered vertically_spaced">
        <h1 style={{ fontSize: "4em" }}>
            <code>404</code>
        </h1>
        Not found
    </div>
);

export const Unauthorized = () => (
    <div className="text_centered vertically_spaced">
        <h1 style={{ fontSize: "4em" }}>
            <code>401</code>
        </h1>
        Unauthorized
    </div>
);

// Shows `fallback` in place of content that fails to display.
export class ErrorBoundary extends React.Component<
    {
        fallback: React.ReactNode;
        // The content gets another try when this value changes.
        resetKey?: unknown;
        children?: React.ReactNode;
    },
    { failed: boolean }
> {
    override state = { failed: false };

    static getDerivedStateFromError() {
        return { failed: true };
    }

    override componentDidUpdate(previous: { resetKey?: unknown }) {
        if (this.state.failed && previous.resetKey !== this.props.resetKey)
            this.setState({ failed: false });
    }

    override render() {
        return this.state.failed ? this.props.fallback : this.props.children;
    }
}

export const DisplayFailed = () => (
    <div className="text_centered vertically_spaced">
        This page couldn't be displayed. Please reload it.
    </div>
);

// Stands in place of a page whose data didn't arrive.
export const LoadFailed = ({
    what,
    retry,
}: {
    what?: string;
    retry: () => Promise<any>;
}) => (
    <div className="text_centered vertically_spaced" data-testid="load-failed">
        <div className="bottom_half_spaced">
            Couldn't load{what ? ` ${what}` : ""}.
        </div>
        <ButtonWithLoading
            classNameArg="active"
            label="TRY AGAIN"
            testId="load-failed-retry"
            onClick={retry}
        />
    </div>
);

export const bigScreen = () => window.innerWidth >= 1024;

// A part of an address that can't be decoded is used as it is.
export const tryDecode = (decode: (text: string) => string, text: string) => {
    try {
        return decode(text);
    } catch (_) {
        return text;
    }
};

export const HeadBar = ({
    title,
    shareLink,
    shareTitle,
    button1,
    button2,
    content,
    menu,
    styleArg,
    burgerTestId = null,
}: {
    title: JSX.Element | string;
    shareLink?: string;
    shareTitle?: string;
    button1?: JSX.Element;
    button2?: JSX.Element;
    content?: JSX.Element;
    menu?: boolean;
    styleArg?: any;
    burgerTestId?: any;
}) => {
    const [showMenu, setShowMenu] = React.useState(false);
    const effStyle = { ...(styleArg || {}) };
    effStyle.flex = 0;
    return (
        <div className="column_container stands_out" style={styleArg}>
            <div className="vcentered">
                <h1
                    className={`max_width_col ${
                        bigScreen() ? "x_large_text" : "larger_text"
                    }`}
                >
                    {title}
                </h1>
                <div className="vcentered flex_ended">
                    {shareLink && (
                        <ShareButton
                            styleArg={effStyle}
                            url={shareLink}
                            title={shareTitle}
                            classNameArg="right_half_spaced"
                        />
                    )}
                    {button1}
                    {button2}
                    {menu && (
                        <BurgerButton
                            styleArg={effStyle}
                            onClick={() => setShowMenu(!showMenu)}
                            pressed={showMenu}
                            testId={burgerTestId}
                        />
                    )}
                    {!menu && content}
                </div>
            </div>
            {menu && showMenu && <div className="top_spaced">{content}</div>}
        </div>
    );
};

// The colours of a realm's label: its own colour with black or white letters, whichever stands
// out more on it.
export const realmColors = (name: string, col?: string) => {
    const luminance = (col: string) => {
        const hex = col.replace("#", "");
        const [r, g, b] = [0, 2, 4].map((at) => {
            const part = parseInt(hex.substring(at, at + 2), 16) / 255;
            return part <= 0.04045
                ? part / 12.92
                : Math.pow((part + 0.055) / 1.055, 2.4);
        });
        return 0.2126 * r + 0.7152 * g + 0.0722 * b;
    };
    const effCol = col || getRealmsData(name)[0] || "#FFFFFF";
    const lum = luminance(effCol);
    // Contrast of black letters against contrast of white ones.
    const color =
        (lum + 0.05) / 0.05 >= 1.05 / (lum + 0.05) ? "black" : "white";
    return { background: effCol, color, fill: color };
};

// Closes the menu that is open in the header, if there is one.
let closeMenu: (() => void) | null = null;
export const setCloseMenu = (close: (() => void) | null) => {
    closeMenu = close;
};

// Phones take a picture of a page when it is left and show it on the way back. So an open menu is
// closed first, and the next page comes once the page without the menu was drawn.
export const openPage = (href: string) => {
    if (!closeMenu) {
        location.href = href;
        return;
    }
    closeMenu();
    requestAnimationFrame(() =>
        requestAnimationFrame(() =>
            setTimeout(() => (location.href = href), 20),
        ),
    );
};

export const RealmSpan = ({
    col,
    name,
    classNameArg,
    styleArg,
}: {
    col?: string;
    name: string;
    classNameArg?: string;
    styleArg?: any;
}) => {
    if (!name) return null;
    const { background, color } = realmColors(name, col);
    return (
        <span
            className={`realm_span ${classNameArg}`}
            onClick={() => openPage(`/#/realm/${name}`)}
            style={{ background, color, whiteSpace: "nowrap", ...styleArg }}
        >
            {name}
        </span>
    );
};

export const currentRealm = () => window.realm || "";

export const ShareButton = ({
    classNameArg,
    title = "Check this out",
    url,
    styleArg,
    text,
}: {
    classNameArg?: string;
    title?: string;
    url: string;
    styleArg?: any;
    text?: boolean;
}) => {
    const fullUlr = `https://${location.host}/${url}`;
    return (
        <button
            title={`Share link to ${fullUlr}`}
            className={classNameArg}
            style={styleArg}
            onClick={async (_) => {
                if (navigator.share) {
                    try {
                        await navigator.share({ title, url: fullUlr });
                    } catch (_) {
                        // The share menu was closed without a choice.
                        return;
                    }
                    showDone("Link shared or copied.");
                    return;
                }
                try {
                    await navigator.clipboard.writeText(fullUlr);
                } catch (_) {
                    showError("Couldn't copy to the clipboard.");
                    return;
                }
                showDone(`Copied to clipboard: ${fullUlr}`);
            }}
        >
            {text ? "SHARE" : <Share styleArg={styleArg} />}
        </button>
    );
};

const regexp = /[\p{Letter}\p{Mark}|\d|\-|_]+/gu;
export const getTokens = (prefix: string, value: string) => {
    const tokens = value
        .split(/\s+/g)
        .filter((token) => {
            const postfix = token.slice(1);
            if (!postfix.match(regexp) || !isNaN(Number(postfix))) return false;
            for (let c of prefix) if (c == token[0]) return true;
            return false;
        })
        .map((token) => (token.match(regexp) || [])[0]);
    const list = [...new Set(tokens)];
    list.sort((b = "", a = "") => a.length - b.length);
    return list;
};

export const setTitle = (value: string) => {
    const name = window.backendCache.config.name;
    const titleElement = document.getElementsByTagName("title")[0];
    if (titleElement)
        titleElement.innerText = value ? `${name}: ${value}` : name;
};

export const HASH_ITERATIONS = 15000;

export const ButtonWithLoading = ({
    id,
    label,
    title,
    onClick,
    classNameArg,
    styleArg,
    testId,
}: {
    id?: string;
    label: any;
    title?: string;
    onClick: () => Promise<any>;
    classNameArg?: string;
    styleArg?: any;
    testId?: any;
}) => {
    let [loading, setLoading] = React.useState(false);
    return (
        <button
            id={id}
            title={title}
            disabled={loading}
            className={`fat ${
                loading ? classNameArg?.replaceAll("active", "") : classNameArg
            }`}
            style={styleArg || null}
            data-testid={testId}
            onClick={async (e) => {
                e.preventDefault();
                setLoading(true);
                try {
                    await onClick();
                } finally {
                    setLoading(false);
                }
            }}
        >
            {loading ? (
                // The wording keeps its place, so that a working button keeps its size.
                <span className="button_working">
                    <span className="button_wording" aria-hidden="true">
                        {label}
                    </span>
                    <Loading spaced={false} />
                </span>
            ) : (
                label
            )}
        </button>
    );
};

export const ToggleButton = ({
    toggler,
    offTitle,
    onTitle,
    classNameArg,
    currState,
    offLabel,
    onLabel,
    testId = null,
}: {
    toggler: () => any;
    offTitle?: string;
    onTitle?: string;
    classNameArg?: string;
    currState: () => boolean;
    offLabel: JSX.Element | string;
    onLabel: JSX.Element | string;
    testId?: any;
}) => {
    // The switch shows what was tapped here while that is on its way, and until the stored
    // state says something else than at the time of the tap. After that the stored state counts
    // again: it can also change on another page that shows the same switch.
    const [tapped, setTapped] = React.useState<{
        on: boolean;
        stored: boolean;
    } | null>(null);
    const [, redraw] = React.useState(0);
    const underway = React.useRef(0);
    const stored = !!currState();
    const waiting = underway.current > 0;
    const on =
        tapped && (waiting || tapped.stored == stored) ? tapped.on : stored;
    React.useEffect(() => {
        const listener = () => redraw((count) => count + 1);
        window.addEventListener(USER_CHANGED, listener);
        return () => window.removeEventListener(USER_CHANGED, listener);
    }, []);
    React.useEffect(() => {
        if (tapped && !waiting && tapped.stored != stored) setTapped(null);
    });
    return (
        <button
            title={on ? onTitle : offTitle}
            className={`${classNameArg}`}
            onClick={(e) => {
                e.preventDefault();
                setTapped({ on: !on, stored });
                const done = (turned?: any) => {
                    underway.current -= 1;
                    // A refusal: what is stored counts again, unless another tap is on its way.
                    if (turned === false && underway.current == 0)
                        setTapped(null);
                    redraw((count) => count + 1);
                };
                underway.current += 1;
                Promise.resolve(toggler()).then(done, () => done(false));
            }}
            data-testid={testId}
        >
            {on ? onLabel : offLabel}
        </button>
    );
};

export const timeAgo = (
    originalTimestamp: BigInt | number,
    absolute?: boolean,
    format: "short" | "long" = "short",
) => {
    const timestamp = Number(originalTimestamp) / 1000000;
    const diff = Number(new Date()) - timestamp;
    const minute = 60 * 1000;
    const hour = minute * 60;
    const day = hour * 24;
    switch (true) {
        case !absolute && diff < minute:
            const seconds = Math.round(diff / 1000);
            return `${seconds}s ago`;
        case !absolute && diff < hour:
            return Math.round(diff / minute) + "m ago";
        case !absolute && diff < day:
            return Math.round(diff / hour) + "h ago";
        case diff < 90 * day:
            return `${new Intl.DateTimeFormat("default", {
                month: format,
                day: "numeric",
            }).format(timestamp)}`;
        default:
            return `${new Intl.DateTimeFormat("default", {
                year: "2-digit",
                month: format,
                day: "numeric",
            }).format(timestamp)}`;
    }
};

const tokenBase = () => Math.pow(10, window.backendCache.config.token_decimals);

export const tokenBalance = (balance: number) =>
    (balance / tokenBase()).toLocaleString();

export const icpCode = (e8s: BigInt, decimals?: number, units = true) => (
    <code className="xx_large_text">
        {tokens(Number(e8s), decimals || 8, decimals == 0)}
        {units && " ICP"}
    </code>
);

export const tokens = (n: number, decimals: number, hideDecimals?: boolean) => {
    let base = Math.pow(10, decimals);
    let v = n / base;
    return (hideDecimals ? Math.floor(v) : v).toLocaleString(undefined, {
        minimumFractionDigits: hideDecimals ? 0 : decimals,
    });
};

export const ICP_LEDGER_ID = Principal.fromText("ryjl3-tyaaa-aaaaa-aaaba-cai");

export const ICP_DEFAULT_FEE = 10000;

export const ICPAccountBalance = ({
    address,
    decimals,
    units,
    heartbeat,
}: {
    address: string | Principal;
    decimals?: number;
    units?: boolean;
    heartbeat?: any;
}) => {
    // Nothing is shown as a balance before one has arrived, and a read that failed doesn't
    // replace a balance that is there.
    const [e8s, setE8s] = React.useState<BigInt | null>(null);
    const loadData = async () => {
        const value = await (typeof address == "string"
            ? window.api.icp_account_balance(address)
            : window.api.account_balance(ICP_LEDGER_ID, { owner: address }));
        if (Number(value) >= 0) setE8s(value);
    };

    React.useEffect(() => {
        loadData();
    }, [address, heartbeat]);

    if (e8s == null) return <code className="xx_large_text">…</code>;
    return icpCode(e8s, decimals, units);
};

export const IcpAccountLink = ({
    address,
    label,
}: {
    address: string;
    label: string;
}) => (
    <a
        target="_blank"
        href={`https://dashboard.internetcomputer.org/account/${address}`}
    >
        {label}
    </a>
);

export const TokenBalance = ({
    ledgerId,
    decimals,
    account,
    symbol,
}: {
    ledgerId: Principal;
    account: IcrcAccount;
    decimals: number;
    symbol: string;
}) => {
    const [balance, setBalance] = React.useState<bigint | null>(null);
    React.useEffect(() => {
        window.api
            .account_balance(ledgerId, account)
            .then((n) => setBalance(n));
    }, []);
    // No number before the balance has arrived.
    if (balance == null) return "…";
    return `${tokens(Number(balance), decimals)} ${symbol}`;
};

// The waiting sign. It moves by itself (see the stylesheet), nothing is drawn again for it.
export const Loading = ({
    classNameArg,
    spaced = true,
}: {
    classNameArg?: string;
    spaced?: boolean;
}) => (
    <div
        className={`${classNameArg || ""} ${
            spaced ? "vertically_spaced" : ""
        } loading_sign no_wrap text_centered left_spaced right_spaced`}
        data-testid="loading-spinner"
        role="status"
        aria-label="Loading"
    >
        <span className="crumbs">
            <i />
            <i />
            <i />
            <i />
            <i />
            <b />
        </span>
    </div>
);

export const loadPosts = async (ids: PostId[]) =>
    ((await window.api.query<Post[]>("posts", ids)) || []).map(expandUser);

export const expandUser = (post: Post) => {
    const id = post.user;
    const { users, rewards } = window.backendCache;
    post.userObject = { id, name: users[id], rewards: rewards[id] };
    return post;
};

export const blobToUrl = (blob: ArrayBuffer) =>
    URL.createObjectURL(
        new Blob([new Uint8Array(blob).buffer], { type: "image/png" }),
    );

export const isRoot = (post: Post) => post.parent == null;

// Id-derived avatar URL: the main canister's /avatar/{id} route 302-redirects to the bucket
// image (or a default placeholder). Pure function of the user id, so it works anywhere a user
// is shown without any extra data. Must use the RAW host on both mainnet and local: the route
// returns a dynamic, uncertified 302, which the boundary/gateway only allows over `.raw.`
// (the certified domain rejects it with "Certification values not found").
export function avatarUrl(userId: UserId) {
    const canisterId = window.backendCache.stats.canister_id;
    const host = MAINNET_MODE
        ? `https://${canisterId}.raw.icp0.io`
        : `http://${canisterId}.raw.localhost:8080`;
    return `${host}/avatar/${userId}`;
}

export const Avatar = ({
    id,
    size,
    classNameArg,
}: {
    id: UserId;
    size?: string | number;
    classNameArg?: string;
}) => (
    <img
        className={`avatar ${classNameArg || ""}`}
        loading="lazy"
        style={size ? { width: size, height: size } : undefined}
        src={avatarUrl(id)}
        alt=""
    />
);

// Sent on `window` when the names of the members were read again.
const NAMES_READ = "names_read";

const NAMES_READ_EVERY_MS = 30 * 1000;
const namesAskedFor = new Set<UserId>();
let namesTimer: any = null;
let namesReadAt = 0;

// Somebody who joined after the names were read has no name on this page yet. The names are read
// once more then: one read for all who are missing, not more often than every half minute, and
// only once for the same member.
const readNamesFor = (id: UserId) => {
    if (namesAskedFor.has(id)) return;
    namesAskedFor.add(id);
    if (namesTimer) return;
    namesTimer = setTimeout(
        async () => {
            namesTimer = null;
            namesReadAt = Date.now();
            const asked = Array.from(namesAskedFor);
            const users =
                await window.api.query<[UserId, string, number][]>("users");
            if (!users) {
                // No answer: a later view of these members may ask again.
                asked.forEach((id) => namesAskedFor.delete(id));
                return;
            }
            const cache = window.backendCache;
            users.forEach(([id, name, rewards]) => {
                cache.users[id] = name;
                if (cache.rewards) cache.rewards[id] = rewards;
            });
            window.dispatchEvent(new Event(NAMES_READ));
        },
        Math.max(0, namesReadAt + NAMES_READ_EVERY_MS - Date.now()),
    );
};

// The name of a member; a missing one is asked for and drawn when it arrives.
const useUserName = (id: UserId): string | undefined => {
    const [, redraw] = React.useState(0);
    const name = window.backendCache.users[id];
    React.useEffect(() => {
        if (name) return;
        const listener = () => redraw((count) => count + 1);
        window.addEventListener(NAMES_READ, listener);
        readNamesFor(id);
        return () => window.removeEventListener(NAMES_READ, listener);
    }, [id, name]);
    return name;
};

export const UserLink = ({
    id,
    classNameArg,
    profile,
    pfp,
}: {
    id: UserId;
    classNameArg?: string;
    profile?: boolean;
    pfp?: boolean;
}) => {
    const userName = useUserName(id);
    if (!userName) return <span>N/A</span>;
    const href = `#/${profile ? "user" : "journal"}/${id}`;
    // pfp is opt-in: avatars only render where a call site asks for them (post headers,
    // profile), never in dense mention/tip lists.
    return pfp ? (
        <span className={`${classNameArg || ""} pfp_link no_wrap`}>
            <Avatar id={id} size="2.5em" />
            <a className="user_link" href={href}>
                {userName}
            </a>
        </span>
    ) : (
        <a className={`${classNameArg} user_link`} href={href}>
            {userName}
        </a>
    );
};

export const userList = (ids: UserId[] = []) =>
    commaSeparated(ids.map((id) => <UserLink key={id} id={id} />));

export const token = (n: number) =>
    Math.ceil(
        n / Math.pow(10, window.backendCache.config.token_decimals),
    ).toLocaleString();

export const tokenWithDecimals = (n: number) => {
    const decimals = window.backendCache.config.token_decimals;
    const value = n / Math.pow(10, decimals);
    return value.toLocaleString(undefined, {
        minimumFractionDigits: 0,
        maximumFractionDigits: 2,
    });
};

// How long a reaction is held before it counts, for members who chose no time of their own.
export const HOLD_MS = 750;
export const isHoldTime = (time?: string) =>
    !!time?.trim() && Number(time) >= 0;

// The canister replaces all settings with what it gets. So the newest ones are read first and only
// the changes are put on top, which keeps what was changed on another device meanwhile. A change to
// `undefined` takes a setting away.
const mergeSettings = async (changes: {
    [name: string]: string | undefined;
}): Promise<any> => {
    const before = window.user;
    await window.reloadUser();
    // Without the newest settings nothing is sent, or old ones could replace them.
    if (!window.user || window.user === before)
        return { Err: "The app didn't answer, please try again" };
    const user = window.user;
    const stored = user.settings;
    const settings: { [name: string]: string } = { ...stored };
    Object.entries(changes).forEach(([name, value]) => {
        if (value === undefined) delete settings[name];
        else settings[name] = value;
    });
    user.settings = settings;
    const response = await window.api.call<any>(
        "update_user_settings",
        settings,
    );
    // Not taken, or nobody knows: what was read before counts until the next reading.
    if (!response || "Err" in response) {
        user.settings = stored;
        if (window.user?.settings === settings) window.user.settings = stored;
    }
    return response || { Err: "The app didn't answer, please try again" };
};

// One after the other: two at once could read the same settings, and the later one would undo the
// earlier. One that hangs holds up the next for a minute at most.
let saving: Promise<any> = Promise.resolve();
export const saveSettings = (changes: {
    [name: string]: string | undefined;
}): Promise<any> => {
    const save = saving.then(() => mergeSettings(changes));
    saving = Promise.race([
        save.catch(() => undefined),
        new Promise((done) => setTimeout(done, 60000)),
    ]);
    return save;
};

export const IconToggleButton = ({
    title,
    icon,
    onClick,
    pressed,
    classNameArg,
    testId = null,
    styleArg,
}: {
    title?: string;
    icon: any;
    onClick: (arg: any) => void;
    pressed?: boolean;
    classNameArg?: string;
    testId?: any;
    styleArg?: { [name: string]: string };
}) => (
    <button
        title={title}
        aria-pressed={pressed}
        data-meta="skipClicks"
        onClick={(e) => {
            e.preventDefault();
            onClick(e);
        }}
        data-testid={testId}
        className={`${
            pressed ? "" : "un"
        }selected reaction_button vcentered ${classNameArg}`}
        style={styleArg}
    >
        {icon}
    </button>
);

export const BurgerButton = ({
    onClick,
    pressed,
    testId = null,
    styleArg,
}: {
    onClick: () => void;
    pressed: boolean;
    testId?: any;
    styleArg?: { [name: string]: string };
}) => {
    const effStyle = { ...styleArg };
    if (pressed) {
        const color = effStyle.color;
        effStyle.color = effStyle.background;
        effStyle.fill = effStyle.background;
        effStyle.background = color;
    }
    return (
        <IconToggleButton
            title="Menu"
            onClick={onClick}
            pressed={pressed}
            icon={<Menu styleArg={effStyle} />}
            testId={testId}
            styleArg={effStyle}
        />
    );
};

export { getPatch, applyPatch } from "./patch";

export const reactionCosts = () =>
    window.backendCache.config.reactions.reduce(
        (acc, [id, cost]) => {
            acc[id] = cost;
            return acc;
        },
        {} as { [id: number]: number },
    );

export function CopyToClipboard({
    value,
    pre = (value) => (
        <span>
            <code>{value}</code> <Clipboard />
        </span>
    ),
    post = (value) => (
        <span>
            <code>{value}</code> <ClipboardCheck />
        </span>
    ),
    displayMap = (e) => e,
    map = (e) => e,
    testId,
    classNameArg,
}: {
    value: string;
    testId?: any;
    map?: (arg: string) => string;
    displayMap?: (arg: any) => any;
    pre?: (arg: JSX.Element) => JSX.Element;
    post?: (arg: JSX.Element) => JSX.Element;
    classNameArg?: string;
}): JSX.Element {
    const [copied, setCopied] = React.useState(false);
    return (
        <span
            title="Copy to clipboard"
            className={`clickable ${classNameArg}`}
            onClick={async () => {
                const text = map(value);
                try {
                    const cb = navigator.clipboard;
                    await cb.writeText(text);
                } catch (err) {
                    console.error(err);
                    showError("Couldn't copy to the clipboard.");
                    return;
                }
                setCopied(true);
                showDone(`Copied to clipboard: ${text}`);
            }}
            data-testid={testId}
        >
            {copied ? post(displayMap(value)) : pre(displayMap(value))}
        </span>
    );
}

export const intFromBEBytes = (bytes: Uint8Array) => {
    let buffer = bytes.buffer;
    let view = new DataView(buffer);
    return Number(view.getBigInt64(0, false)); // false for big endian
};

export const intToBEBytes = (val: number) => {
    let buffer = new ArrayBuffer(8);
    let view = new DataView(buffer);
    view.setBigInt64(0, BigInt(val), false); // false for big endian
    return new Uint8Array(buffer);
};

export const FlagButton = ({
    id,
    domain,
    text,
}: {
    id: number;
    domain: string;
    text?: boolean;
}) => (
    <ButtonWithLoading
        title="Flag post"
        classNameArg="max_width_col"
        onClick={async () => {
            let reason = "";
            let success = false;
            const max_size = window.backendCache.config.max_report_length;
            while (!success) {
                reason =
                    prompt(
                        `You are reporting this ${
                            domain == "post" ? "post" : "user"
                        } to arbiters. ` +
                            (domain == "user"
                                ? `It is recommended to talk to arbiters first. `
                                : "") +
                            `Reporting is a SERIOUS measure. ` +
                            `If there is a chance to convince a user to stop misbehaving, please do this without a report! ` +
                            `If the report gets rejected, you'll lose ` +
                            window.backendCache.config[
                                domain == "post"
                                    ? "reporting_penalty_post"
                                    : "reporting_penalty_misbehaviour"
                            ] +
                            ` credits and rewards. If you want to continue, please justify the report very well.`,
                        reason,
                    ) || "";
                if (reason.length == 0) return;
                if (reason.length > max_size) {
                    // Read before the question comes again.
                    await showImportant(
                        `The report has ${reason.length} characters, but has to have between 0 and ${max_size}. Please adjust accordingly.`,
                        "note",
                    );
                } else {
                    success = true;
                }
            }
            if (reason) {
                let response = await window.api.call<{ [name: string]: any }>(
                    "report",
                    domain,
                    id,
                    reason,
                );
                if (response && "Err" in response) {
                    showError(response.Err);
                    return;
                }
                showDone("Report accepted! Thank you!");
            }
        }}
        label={text ? "REPORT" : <Flag />}
    />
);

export const ReportBanner = ({
    id,
    reportArg,
    domain,
}: {
    id: number;
    reportArg: Report;
    domain: string;
}) => {
    const [report, setReport] = React.useState(reportArg);
    const { confirmed_by, rejected_by } = report;
    let tookAction =
        window.user?.id == report.reporter ||
        rejected_by.concat(confirmed_by).includes(window.user.id);
    let buttons: [string, boolean][] = [
        ["🛑 DISAGREE", false],
        ["✅ AGREE", true],
    ];
    return (
        <div className="banner">
            <strong>
                This {domain == "post" ? "post" : "user"} was REPORTED. Please
                confirm the deletion or reject the report.
            </strong>
            <Content value={report.reason} linksOnly={true} />
            {!tookAction && (
                <div
                    className="row_container"
                    style={{ justifyContent: "center" }}
                >
                    {buttons.map(([label, val]) => (
                        <ButtonWithLoading
                            title={label}
                            key={label}
                            onClick={async () => {
                                let result = await window.api.call<{
                                    [name: string]: any;
                                }>("vote_on_report", domain, id, val);
                                if (result && "Err" in result) {
                                    showError(result.Err);
                                    return;
                                }
                                const updatedReport =
                                    domain == "post"
                                        ? (await loadPosts([id]))[0]?.report
                                        : (
                                              await window.api.query<User>(
                                                  "user",
                                                  [id.toString()],
                                              )
                                          )?.report;
                                if (updatedReport) setReport(updatedReport);
                            }}
                            label={label}
                        />
                    ))}
                </div>
            )}
        </div>
    );
};

export function popUp<T>(content: JSX.Element): null | Promise<T> {
    const preview = document.getElementById("preview");
    if (!preview) return null;
    while (preview.hasChildNodes()) {
        let firstChild = preview.firstChild;
        if (firstChild) preview.removeChild(firstChild);
    }
    preview.style.display = "flex";
    preview.style.flexDirection = "column";
    preview.style.justifyContent = "center";
    const closePreview = () => (preview.style.display = "none");

    preview.onclick = (event) => {
        let target: any = event.target;
        if (target?.id == "preview") preview.style.display = "none";
    };
    const root = document.createElement("div");
    root.className = "popup_body";
    preview.appendChild(root);

    const promise = new Promise((resolve: (arg: T) => void) => {
        createRoot(root).render(
            <>
                <div
                    data-testid="popup-close-button"
                    className="clickable row_container bottom_spaced"
                    onClick={closePreview}
                >
                    <div style={{ marginLeft: "auto" }}>
                        <Close classNameArg="action" size={18} />
                    </div>
                </div>
                {React.cloneElement(content, {
                    popUpCallback: (arg: T) => {
                        closePreview();
                        resolve(arg);
                    },
                })}
            </>,
        );
    });

    return promise;
}

const DAY = 24 * 60 * 60 * 1000;

export const noiseControlBanner = (
    domain: "realm" | "user",
    filter: UserFilter,
    user: User,
) => {
    const err = checkUserFilterMatch(filter, user);
    const prefix =
        domain == "realm"
            ? "You cannot post to this realm"
            : "You cannot interact with this user";
    return err ? (
        <div className="banner vertically_spaced">{`${prefix}: ${err}`}</div>
    ) : null;
};

export const secondsSince = (timestamp: BigInt) =>
    (Number(new Date()) - Number(timestamp) / 1000000) / 1000;

const daysOld = (timestamp: bigint, days: number) =>
    (Number(new Date()) - Number(timestamp) / 1000000) / DAY < days;

const recentlyConfirmed = (report: Report | undefined) =>
    report &&
    report.closed &&
    report.confirmed_by.length > report.rejected_by.length &&
    daysOld(
        report.timestamp,
        window.backendCache.config.user_report_validity_days,
    );

// Follows the rules of `User::controversial` in the backend.
const controversialUser = ({ id, rewards, report, post_reports }: User) =>
    id != 0 &&
    id != 2 &&
    (rewards < 0 ||
        recentlyConfirmed(report) ||
        Object.values(post_reports).some((timestamp) =>
            daysOld(
                timestamp,
                window.backendCache.config.user_report_validity_days,
            ),
        ));

const checkUserFilterMatch = (
    filter: UserFilter,
    user: User,
): string | null => {
    if (!filter || !user) return null;
    const { age_days, safe, balance, num_followers, downvotes } = filter;
    const { downvote_counting_period_days, user_report_validity_days } =
        window.backendCache.config;
    if (daysOld(user.timestamp, age_days)) {
        return "account age is too low";
    }
    if (safe && controversialUser(user)) {
        return `negative rewards or a report that was confirmed in the last ${user_report_validity_days} days`;
    }
    if (balance * tokenBase() > user.balance + user.cold_balance) {
        return "token balance too low";
    }
    if (num_followers > user.followers.length) {
        return "number of followers insufficient";
    }
    if (downvotes > 0 && Object.entries(user.downvotes).length > downvotes) {
        return `number of downvotes on your posts in the last ${downvote_counting_period_days} days`;
    }

    return null;
};

export const hash = async (value: string, iterations: number) => {
    let hash = new TextEncoder().encode(value);
    for (let i = 0; i < iterations; i++)
        hash = new Uint8Array(await crypto.subtle.digest("SHA-256", hash));
    return hash;
};

export const ArrowDown = ({ onClick }: { onClick?: () => void }) => (
    <div onClick={onClick} className="text_centered bottom_spaced top_spaced">
        <CarretDown classNameArg="action" />
    </div>
);
