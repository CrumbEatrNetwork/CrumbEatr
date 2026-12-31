import * as React from "react";
import { PostFeed } from "./post_feed";
import { Search } from "./search";
import { bigScreen, currentRealm, Loading, NotFound } from "./common";
import { New, User, Bars, Gem, Infinity, Document, Fire, Realm } from "./icons";
import { PostId } from "./types";

// Counts down to New Year by the member's own clock, shows a wish for two days, then nothing.
const HOUR = 60 * 60;
const secondsLeft = () =>
    Math.ceil((new Date(2027, 0, 1).getTime() - Date.now()) / 1000);
// From the left and from the top in percent, size in rem, start of the twinkling in seconds.
const SPARKS = [
    [4, 14, 1.3, 0],
    [12, 66, 0.8, 0.7],
    [21, 20, 0.7, 1.4],
    [78, 16, 0.8, 0.4],
    [86, 68, 1.1, 1.1],
    [93, 24, 0.7, 1.8],
];

const NewYear = () => {
    const [left, setLeft] = React.useState(secondsLeft);
    const shown = left < 100 * HOUR && left > -48 * HOUR;
    React.useEffect(() => {
        if (!shown) return;
        const timer = setInterval(() => setLeft(secondsLeft()), 250);
        return () => clearInterval(timer);
    }, [shown]);
    if (!shown) return null;
    return (
        <div className="new_year" data-testid="new-year">
            {SPARKS.map(([x, y, size, delay], i) => (
                <span
                    key={i}
                    className="spark"
                    aria-hidden="true"
                    style={{
                        left: `${x}%`,
                        top: `${y}%`,
                        fontSize: `${size}rem`,
                        animationDelay: `-${delay}s`,
                    }}
                >
                    ✦
                </span>
            ))}
            {left > 0 ? (
                <>
                    <span className="new_year_title">2027 STARTS IN</span>
                    <span className="new_year_time">
                        <TimePart value={left / HOUR} label="HOURS" />:
                        <TimePart value={(left / 60) % 60} label="MINUTES" />:
                        <TimePart value={left % 60} label="SECONDS" />
                    </span>
                </>
            ) : (
                <span className="new_year_wish">HAPPY NEW YEAR! 🥂</span>
            )}
        </div>
    );
};

const TimePart = ({ value, label }: { value: number; label: string }) => (
    <span>
        <span>
            {String(Math.floor(value))
                .padStart(2, "0")
                .split("")
                .map((digit, i) => (
                    <i key={i}>{digit}</i>
                ))}
        </span>
        <small>{label}</small>
    </span>
);

export const Landing = () => {
    const user = window.user;
    const realm = currentRealm();
    // A realm opens with its newest posts: TRENDING only knows the last four weeks, and most
    // realms are quieter than that.
    const [feed, setFeed] = React.useState(
        currentRealm() ? "NEW" : (user && user.settings.tab) || "TRENDING",
    );
    // The page only knows the realms that were active lately. Any other one can be quiet, new,
    // or not exist at all.
    const [realmStatus, setRealmStatus] = React.useState(
        !realm || realm in window.backendCache.realms_data
            ? "found"
            : "unknown",
    );
    // The first posts wait a moment for the tags above them, so that they don't get pushed down.
    const [tagsSettled, setTagsSettled] = React.useState(false);
    React.useEffect(() => {
        if (realmStatus != "unknown") return;
        window.api
            .query<any[]>("realms", [realm])
            .then((result) =>
                setRealmStatus(
                    result && result.length == 0 ? "missing" : "found",
                ),
            );
    }, []);
    let labels: [JSX.Element, string][] = [
        [<New />, "NEW"],
        [<Fire />, "TRENDING"],
    ];
    if (!realm) {
        if (user) {
            // If user didn't configure noise filters, hide NEW
            const { age_days, balance, num_followers } = user.filters.noise;
            if (age_days == 0 && balance == 0 && num_followers == 0)
                labels = labels.slice(1);
            labels.push([
                <User classNameArg="vertically_aligned" />,
                "PERSONAL",
            ]);
            if (user.realms.length > 0) labels.push([<Realm />, "REALMS"]);
        } else {
            labels = labels.slice(1);
            labels.push([<Realm />, "BEST IN REALMS"]);
        }
    }

    const title = (
        <div className="text_centered vertically_spaced small_text">
            {labels.map(([icon, id]: [JSX.Element, string]) => (
                <button
                    key={id}
                    data-testid={`tab-${id}`}
                    onClick={() => {
                        // The settings as they are now: this page can be older than their
                        // last change, and all of them are sent.
                        const user = window.user;
                        if (user && !currentRealm()) {
                            user.settings.tab = id;
                            window.api.call<any>(
                                "update_user_settings",
                                user.settings,
                            );
                        }
                        setFeed(id);
                    }}
                    className={feed == id ? "active" : "unselected"}
                >
                    {icon} {id}
                </button>
            ))}
        </div>
    );

    if (realmStatus == "missing") return <NotFound />;
    if (realmStatus == "unknown") return <Loading />;

    return (
        <>
            {!user && !realm && (
                <div className="spaced vertically_spaced text_centered">
                    <h1>ENTER</h1>
                    <span>Break free from the algorithm.</span>
                </div>
            )}
            {!user && <Links />}
            <Search />
            {!realm && <NewYear />}
            <TagCloud
                size={bigScreen() ? 60 : 30}
                heartbeat={feed}
                realm={realm}
                onSettled={() => setTagsSettled(true)}
            />
            <PostFeed
                hold={!tagsSettled}
                heartbeat={feed}
                refreshRateSecs={10 * 60}
                title={title}
                feedLoader={async (page: number, offset: PostId) => {
                    if (feed == "PERSONAL")
                        return await window.api.query(
                            "personal_feed",
                            page,
                            offset,
                        );
                    if (feed == "BEST IN REALMS")
                        return await window.api.query(
                            "hot_realm_posts",
                            realm,
                            page,
                            offset,
                        );
                    if (feed == "TRENDING")
                        return await window.api.query(
                            "hot_posts",
                            realm,
                            page,
                            offset,
                        );
                    if (feed == "REALMS")
                        return await window.api.query(
                            "realms_posts",
                            page,
                            offset,
                        );
                    else
                        return await window.api.query(
                            "last_posts",
                            realm,
                            page,
                            offset,
                            // only enable noise filtering outside of realms
                            !currentRealm(),
                        );
                }}
            />
        </>
    );
};

// The tags that were shown, by realm: on the way back they are there at once.
const shownTags: { [realm: string]: [string, number][] } = {};

export const TagCloud = ({
    size,
    heartbeat,
    realm,
    onSettled,
}: {
    size: number;
    heartbeat: any;
    realm: string;
    // Called when it is known what is shown here.
    onSettled?: () => void;
}) => {
    const [tags, setTags] = React.useState<[string, number][] | undefined>(
        shownTags[realm],
    );
    const loadTags = async () => {
        let tags =
            (await window.api.query<[string, number][]>(
                "recent_tags",
                realm,
                size,
            )) || [];
        const occurences = tags.map(([_, N]) => Number(N));
        const max = Math.max(...occurences);
        const min = Math.min(...occurences);
        tags = tags.map(([tag, N]) => [
            tag,
            Math.ceil(((N - min) / (max - min)) * 10),
        ]);
        tags.sort((a, b) => (a[0] > b[0] ? 1 : -1));
        shownTags[realm] = tags;
        setTags(tags);
    };
    React.useEffect(() => {
        if (tags) onSettled?.();
        loadTags().finally(() => onSettled?.());
    }, [heartbeat]);
    // Nothing is shown while the tags are on their way.
    if (tags == null) return null;
    if (tags.length == 0) return null;
    return (
        <div id="tag_cloud" className="row_container ">
            {tags.map(([tag, size]) => (
                <a
                    key={tag}
                    className={`tag size${size}`}
                    href={`#/feed/${tag}`}
                >
                    {tag}
                </a>
            ))}
        </div>
    );
};

export const Links = ({}) => {
    return (
        <div
            className={`${
                bigScreen() ? "row_container icon_bar" : "dynamic_table tripple"
            } vertically_spaced spaced`}
        >
            <a title="NEW POSTS" className="icon_link" href="/#/posts">
                <New /> ALL NEW POSTS
            </a>
            <a title="WHITE PAPER" className="icon_link" href="/#/whitepaper">
                <Document /> WHITE PAPER
            </a>
            <a title="DASHBOARD" className="icon_link" href="/#/dashboard">
                <Bars /> DASHBOARD
            </a>
            <a title="PROPOSALS" className="icon_link" href="/#/proposals">
                <Infinity /> PROPOSALS
            </a>
            <a title="TOKENS" className="icon_link" href="/#/tokens">
                <Gem /> TOKENS
            </a>
            <a title="REALMS" className="icon_link" href={`/#/realms`}>
                <Realm /> REALMS
            </a>
        </div>
    );
};
