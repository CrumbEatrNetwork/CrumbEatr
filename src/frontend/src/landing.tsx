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

// The fireworks go off once on a device: at midnight, or at the first visit in the two days after it.
const FIREWORKS_SEEN = "fireworks_2027";
const firstFireworks = () => {
    if (matchMedia("(prefers-reduced-motion: reduce)").matches) return false;
    try {
        if (localStorage.getItem(FIREWORKS_SEEN)) return false;
        localStorage.setItem(FIREWORKS_SEEN, "1");
        return true;
    } catch (_) {
        return false;
    }
};

const NewYear = () => {
    const [left, setLeft] = React.useState(secondsLeft);
    const [fireworks, setFireworks] = React.useState(false);
    const card = React.useRef<HTMLDivElement>(null);
    const shown = left < 100 * HOUR && left > -48 * HOUR;
    React.useEffect(() => {
        if (!shown) return;
        const timer = setInterval(() => {
            setLeft(secondsLeft());
            // Only while somebody can see them: not in a tab or a page in the background.
            if (
                secondsLeft() <= 0 &&
                card.current?.offsetParent &&
                document.visibilityState == "visible" &&
                firstFireworks()
            )
                setFireworks(true);
        }, 250);
        return () => clearInterval(timer);
    }, [shown]);
    if (!shown) return null;
    return (
        <div className="new_year" data-testid="new-year" ref={card}>
            {fireworks && <Fireworks onEnd={() => setFireworks(false)} />}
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

type Spark = {
    x: number;
    y: number;
    // Speed in screen heights a second.
    vx: number;
    vy: number;
    color: string;
    life: number;
    age: number;
    fall: number;
    size: number;
};

const FIREWORK_COLORS = [
    ["#ffae2b", "#ffe9b0"],
    ["#75fba5", "#e6fff0"],
    ["#ff6b45", "#ffd9a0"],
    ["#7cc8ff", "#ffffff"],
    ["#ff7ad1", "#ffe3f5"],
];

// When each rocket leaves (in seconds), where it bursts (parts of the screen), its colors and its
// size. The last three are the golden finale.
const ROCKETS = [
    [0, 0.5, 0.26, 0, 1],
    [0.55, 0.24, 0.34, 1, 0.8],
    [0.95, 0.77, 0.2, 2, 0.9],
    [1.5, 0.4, 0.16, 3, 0.85],
    [1.95, 0.68, 0.38, 4, 0.8],
    [2.4, 0.2, 0.18, 0, 0.9],
    [3.2, 0.5, 0.2, 0, 1.45],
    [3.35, 0.22, 0.3, 0, 1.15],
    [3.5, 0.78, 0.3, 0, 1.15],
];
const FINALE = 6;
const CLIMB = 0.75;

// Draws the fireworks over the whole screen, lets every tap through and tells when they are over.
const Fireworks = ({ onEnd }: { onEnd: () => void }) => {
    const ref = React.useRef<HTMLCanvasElement>(null);
    React.useEffect(() => {
        const canvas = ref.current;
        const pen = canvas?.getContext("2d");
        if (!canvas || !pen) return onEnd();
        const scale = Math.min(window.devicePixelRatio || 1, 2);
        const [width, height] = [window.innerWidth, window.innerHeight];
        canvas.width = width * scale;
        canvas.height = height * scale;
        pen.scale(scale, scale);
        const waiting = ROCKETS.map((rocket, i) => ({ rocket, i }));
        let sparks: Spark[] = [];
        let begin = 0;
        let last = 0;
        let frame = 0;

        const line = (
            x: number,
            y: number,
            toX: number,
            toY: number,
            color: string,
            size: number,
            light: number,
        ) => {
            pen.strokeStyle = color;
            // A wide soft line under a thin bright one looks like a glow.
            for (const [wide, strength] of [
                [5, 0.07],
                [2.4, 0.15],
                [1, 1],
            ]) {
                pen.globalAlpha = Math.max(0, Math.min(1, light * strength));
                pen.lineWidth = size * wide;
                pen.beginPath();
                pen.moveTo(x, y);
                pen.lineTo(toX, toY);
                pen.stroke();
            }
        };

        const burst = ([, x, y, colors, size]: number[], golden: boolean) => {
            const flash = pen.createRadialGradient(
                x * width,
                y * height,
                0,
                x * width,
                y * height,
                height * 0.16 * size,
            );
            flash.addColorStop(0, "rgba(255, 250, 230, 0.9)");
            flash.addColorStop(1, "rgba(255, 220, 140, 0)");
            pen.globalAlpha = 1;
            pen.fillStyle = flash;
            pen.fillRect(0, 0, width, height);
            const count = golden ? 170 : 120;
            for (let n = 0; n < count; n++) {
                const angle = Math.random() * 2 * Math.PI;
                // Most of them near the edge, as seen from outside a ball of sparks.
                const speed =
                    (golden ? 0.44 : 0.52) *
                    size *
                    Math.sqrt(1 - Math.random() ** 2 * 0.92);
                sparks.push({
                    x: x * width,
                    y: y * height,
                    vx: Math.cos(angle) * speed,
                    vy: Math.sin(angle) * speed,
                    color: FIREWORK_COLORS[colors][Math.random() < 0.3 ? 1 : 0],
                    life: (golden ? 2.2 : 1.4) * (0.7 + Math.random() * 0.5),
                    age: 0,
                    fall: golden ? 0.13 : 0.2,
                    size: golden ? 1.5 : 1.8,
                });
            }
        };

        const draw = (now: number) => {
            begin = begin || now;
            const time = (now - begin) / 1000;
            const step = Math.min(0.05, last ? (now - last) / 1000 : 0);
            last = now;
            // What was drawn before fades out, which leaves the trails.
            pen.globalCompositeOperation = "destination-out";
            pen.fillStyle = "#000";
            pen.globalAlpha = 1 - Math.pow(0.0025, step);
            pen.fillRect(0, 0, width, height);
            pen.globalCompositeOperation = "lighter";
            for (const flight of [...waiting]) {
                const [start, x, y] = flight.rocket;
                const part = (time - start) / CLIMB;
                if (part < 0) continue;
                if (part >= 1) {
                    waiting.splice(waiting.indexOf(flight), 1);
                    burst(flight.rocket, flight.i >= FINALE);
                    continue;
                }
                // Fast at first and slower towards the top, in a slight curve.
                const at = (t: number) => [
                    (x + (0.5 - x) * 0.25 * (1 - t)) * width,
                    (1.02 - (1.02 - y) * (1 - (1 - t) ** 2)) * height,
                ];
                const [fromX, fromY] = at(Math.max(0, part - step / CLIMB));
                const [toX, toY] = at(part);
                line(fromX, fromY, toX, toY, "#ffe9b0", 2, 1 - part * 0.6);
            }
            const slow = Math.pow(0.16, step);
            for (const spark of sparks) {
                const [x, y] = [spark.x, spark.y];
                spark.age += step;
                spark.vx *= slow;
                spark.vy = spark.vy * slow + spark.fall * step;
                spark.x += spark.vx * step * height;
                spark.y += spark.vy * step * height;
                const left = 1 - spark.age / spark.life;
                // The last part of their life they glitter.
                const light =
                    left < 0.4 && Math.random() < 0.45
                        ? left * 0.3
                        : left * 1.6;
                line(x, y, spark.x, spark.y, spark.color, spark.size, light);
            }
            sparks = sparks.filter((spark) => spark.age < spark.life);
            if (waiting.length || sparks.length || time < 1)
                frame = requestAnimationFrame(draw);
            else onEnd();
        };
        frame = requestAnimationFrame(draw);
        return () => cancelAnimationFrame(frame);
    }, []);
    return (
        <canvas
            className="fireworks"
            aria-hidden="true"
            data-testid="fireworks"
            ref={ref}
        />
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
