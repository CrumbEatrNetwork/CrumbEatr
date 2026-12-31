import * as React from "react";
import { bigScreen, isRoot, Loading, expandUser } from "./common";
import { PostView } from "./post";
import { Post, PostId } from "./types";

export const PostFeed = ({
    classNameArg,
    focusedPost,
    feedLoader,
    heartbeat,
    title,
    thread,
    includeComments,
    highlighted,
    useList,
    journal,
    refreshRateSecs = 0,
    byId,
    hasMore,
    hold,
}: {
    classNameArg?: string;
    focusedPost?: PostId;
    feedLoader: (
        page: number,
        offset: number,
        comments?: boolean,
    ) => Promise<Post[] | null>;
    heartbeat?: any;
    title?: JSX.Element;
    thread?: boolean;
    includeComments?: boolean;
    highlighted?: PostId[];
    useList?: boolean;
    journal?: boolean;
    refreshRateSecs?: number;
    // For feeds that run from the newest post to the oldest one: the next page starts at the last
    // post shown and not at a page number, so the way to it isn't walked again each time.
    byId?: boolean;
    // Whether more can follow a page with that many posts. Without it, a full page of the usual
    // size means that there can be more.
    hasMore?: (page: number, loaded: number) => boolean;
    // The first posts wait while this is set, a moment at most: for something above the feed
    // that would push them down when it arrives.
    hold?: boolean;
}) => {
    const [page, setPage] = React.useState(0);
    // The first and the last post that were read.
    const first = React.useRef(0);
    const last = React.useRef(0);
    const request = React.useRef(0);
    const [posts, setPosts] = React.useState<Post[]>([]);
    const [loading, setLoading] = React.useState(true);
    const [failed, setFailed] = React.useState(false);
    const [displayPageFlipper, setPageVlipperVisibility] =
        React.useState(!thread);
    const [refreshBeat, setRefreshBeat] = React.useState(0);
    const lastRefresh = React.useRef(0);
    const root = React.useRef<HTMLDivElement>(null);
    // Posts that were just read come in one after the other. Only then: a feed that is shown
    // again on the way back is there at once.
    const [arriving, setArriving] = React.useState(false);
    const arrived = React.useRef<any>(null);
    React.useEffect(() => () => clearTimeout(arrived.current), []);
    const arrive = () => {
        setArriving(true);
        clearTimeout(arrived.current);
        arrived.current = setTimeout(() => setArriving(false), 700);
    };
    const [held, setHeld] = React.useState(!!hold);
    const holding = React.useRef(!!hold);
    const release = () => {
        if (!holding.current) return;
        holding.current = false;
        setHeld(false);
        arrive();
    };
    React.useEffect(() => {
        if (!hold) release();
    }, [hold]);
    React.useEffect(() => {
        const timer = setTimeout(release, 1500);
        return () => clearTimeout(timer);
    }, []);

    React.useEffect(() => {
        if (!refreshRateSecs) return;
        // Looked at once per period: the feed is read again if nobody used the app for that
        // long. A feed that was left for another page stays as it was, for the way back.
        const timer = setInterval(() => {
            const idle =
                Number(new Date()) - Number(window.lastActivity) >=
                refreshRateSecs * 1000;
            const onScreen = root.current?.offsetParent != null;
            if (idle && onScreen) setRefreshBeat((beat) => beat + 1);
        }, refreshRateSecs * 1000);
        return () => clearInterval(timer);
    }, [refreshRateSecs]);

    const loadPage = async (page: number, background?: boolean) => {
        const id = ++request.current;
        // A refresh in the background shows no loading indicator.
        setLoading(!background);
        if (!background) setFailed(false);
        const loadedPost = await feedLoader(
            byId ? 0 : page,
            page == 0 ? 0 : byId ? last.current : first.current,
            !!includeComments,
        );
        // Something else was asked for in the meantime, for example another tab.
        if (id != request.current) return;
        if (!loadedPost) {
            // A refresh in the background that got no answer leaves the feed as it is.
            if (!background) {
                if (page == 0) setPosts([]);
                setFailed(true);
            }
            setLoading(false);
            return;
        }
        const nextPosts = loadedPost.map(expandUser);
        setPosts((shown) => {
            if (page == 0) return nextPosts;
            // The feed can move on between two pages, so a post can arrive twice.
            const ids = new Set(shown.map((post) => post.id));
            return shown.concat(nextPosts.filter((post) => !ids.has(post.id)));
        });
        if (page == 0) {
            setFailed(false);
            if (!background) arrive();
        }
        if (nextPosts.length > 0) {
            if (page == 0) first.current = nextPosts[0].id;
            last.current = nextPosts[nextPosts.length - 1].id;
        }
        // A full page means there can be more, also if some of its posts were there already.
        setPageVlipperVisibility(
            !thread &&
                (hasMore
                    ? hasMore(page, nextPosts.length)
                    : nextPosts.length >=
                          window.backendCache.config.feed_page_size &&
                      !(byId && last.current == 0)),
        );
        setLoading(false);
    };

    React.useEffect(() => {
        const background = refreshBeat != lastRefresh.current;
        lastRefresh.current = refreshBeat;
        // Who has read on keeps the place: a refresh would take the list back to its first page.
        if (background && (loading || page > 0)) return;
        setPage(0);
        loadPage(0, background);
    }, [heartbeat, refreshBeat]);

    const itemRenderer = (
        post: Post,
        firstItem?: boolean,
        lastItem?: boolean,
    ) => (
        <PostView
            id={post.id}
            key={post.id}
            data={post}
            highlighted={highlighted}
            isFeedItem={true}
            isJournalView={journal}
            classNameArg={`${
                !isRoot(post) && thread
                    ? "comment"
                    : firstItem && thread
                      ? "prime"
                      : "feed_item"
            }`}
            focused={post.id == focusedPost}
            isCommentView={thread}
            isThreadView={thread && !lastItem}
        />
    );

    const useGrid =
        !useList && bigScreen() && window.user?.settings.columns != "off";
    let renderColumns = () =>
        posts.map((item, i) =>
            itemRenderer(item, i == 0, i == posts.length - 1),
        );
    const renderGrid = () => (
        <GridFeed posts={posts} itemRenderer={itemRenderer} />
    );

    const waiting = loading || (held && page == 0);
    return (
        <div
            className={`${classNameArg || ""} ${arriving ? "arriving" : ""}`}
            ref={root}
        >
            {title && title}
            {(!waiting || page > 0) &&
                (useGrid ? renderGrid() : renderColumns())}
            {waiting &&
                (page == 0 && !thread ? (
                    <FeedPlaceholder columns={useGrid ? 2 : 1} />
                ) : (
                    <Loading />
                ))}
            {failed && !waiting && (
                <div className="text_centered vertically_spaced">
                    <div className="bottom_half_spaced">Couldn't load.</div>
                    <button className="active" onClick={() => loadPage(page)}>
                        TRY AGAIN
                    </button>
                </div>
            )}
            {!failed && !waiting && !thread && posts.length == 0 && (
                <div
                    className="text_centered vertically_spaced"
                    style={{ opacity: 0.65 }}
                >
                    No crumbs here yet.
                </div>
            )}
            {displayPageFlipper && !waiting && !failed && posts.length > 0 && (
                <div style={{ display: "flex", justifyContent: "center" }}>
                    <button
                        className="pageFlipper"
                        onClick={async () => {
                            const nextPage = page + 1;
                            setPage(nextPage);
                            await loadPage(nextPage);
                        }}
                    >
                        MORE
                    </button>
                </div>
            )}
        </div>
    );
};

// The shape of a feed while its first posts are on their way.
const PlaceholderPost = () => (
    <div className="placeholder_post">
        <div className="placeholder_head">
            <span className="placeholder_block placeholder_avatar" />
            <span
                className="placeholder_block placeholder_line"
                style={{ width: "35%", marginTop: 0 }}
            />
        </div>
        <span
            className="placeholder_block placeholder_line"
            style={{ width: "92%" }}
        />
        <span
            className="placeholder_block placeholder_line"
            style={{ width: "70%" }}
        />
    </div>
);

const FeedPlaceholder = ({ columns }: { columns: number }) => (
    <div
        className={columns > 1 ? "row_container" : undefined}
        data-testid="feed-placeholder"
        role="status"
        aria-label="Loading"
    >
        {Array.from({ length: columns }, (_, column) => (
            <div
                key={column}
                className={columns > 1 ? "grid_column" : undefined}
                style={
                    columns > 1
                        ? column == 0
                            ? { marginRight: "auto" }
                            : { marginLeft: "auto" }
                        : undefined
                }
            >
                <PlaceholderPost />
                <PlaceholderPost />
                {columns == 1 && <PlaceholderPost />}
            </div>
        ))}
    </div>
);

const GridFeed = ({
    posts,
    itemRenderer,
}: {
    posts: Post[];
    itemRenderer: (post: Post, last_item?: boolean) => JSX.Element;
}) => {
    const columnLeft = posts.filter((_, i) => i % 2 == 0);
    const columnRight = posts.filter((_, i) => i % 2 == 1);
    return (
        <div className="row_container">
            <div className="grid_column" style={{ marginRight: "auto" }}>
                {columnLeft.map((p) => itemRenderer(p))}
            </div>
            <div className="grid_column" style={{ marginLeft: "auto" }}>
                {columnRight.map((p) => itemRenderer(p))}
            </div>
        </div>
    );
};
