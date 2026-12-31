import * as React from "react";
import { Form } from "./form";
import { Content } from "./content";
import { PollView } from "./poll";
import {
    isRoot,
    BurgerButton,
    timeAgo,
    ToggleButton,
    NotFound,
    applyPatch,
    ShareButton,
    commaSeparated,
    Loading,
    reactionCosts,
    loadPosts,
    HOLD_MS,
    IconToggleButton,
    isHoldTime,
    RealmSpan,
    setTitle,
    ButtonWithLoading,
    bigScreen,
    UserLink,
    FlagButton,
    ReportBanner,
    tokens,
    currentRealm,
    noiseControlBanner,
    getRealmsData,
    expandUser,
    ArrowDown,
    failed,
    fitsOneMessage,
    switchCall,
    openPage,
} from "./common";
import {
    reaction2icon,
    Edit,
    Save,
    Unsave,
    Repost,
    Coin,
    New,
    CarretRight,
    Trash,
    Comment,
    Close,
    Bell,
    BellOff,
    More,
} from "./icons";
import { ProposalView } from "./proposals";
import { Post, PostId, UserId } from "./types";
import { MAINNET_MODE } from "./env";
import { showError, showNote } from "./notice";
import { UNCLEAR_RESULT } from "./api";
import { sendTip } from "./forms";

// The text of a post, or of one of its earlier versions.
const bodyOf = (post: Post, version?: number) => {
    let body = post.body;
    if (version != undefined && !isNaN(version)) {
        for (let i = post.patches.length - 1; i >= version; i--) {
            const [_timestamp, patch] = post.patches[i];
            body = applyPatch(body, patch)[0];
        }
    }
    return body;
};

// The same post can be on the screen more than once: as a card in a feed and on its own page,
// for example. A view that adds a reaction or a comment tells the other views of that post, and
// the views of the posts above it, whose comment counts grow as well.
type PostChange = {
    id: PostId;
    above: PostId[];
    reaction?: number;
    comment?: PostId;
    // All reactions of the post as they really are, after one that didn't go through.
    reactions?: { [id: number]: UserId[] };
    // The post was changed as a whole (deleted, tipped, moved out of its realm): its other views
    // read it again.
    stored?: boolean;
};

const POST_CHANGED = "post_changed";

// The parents of the posts shown so far.
const parents = new Map<PostId, PostId | undefined>();

const announce = (
    post: Post,
    change: {
        reaction?: number;
        comment?: PostId;
        reactions?: { [id: number]: UserId[] };
        stored?: boolean;
    },
) => {
    const above: PostId[] = [];
    let id = post.parent;
    while (id != undefined && !above.includes(id)) {
        above.push(id);
        id = parents.get(id);
    }
    window.dispatchEvent(
        new CustomEvent<PostChange>(POST_CHANGED, {
            detail: { id: post.id, above, ...change },
        }),
    );
};

// Returns the post as it is if it already knows about the change.
const withChange = (
    post: Post,
    { id, above, reaction, comment, reactions }: PostChange,
): Post => {
    const userId = window.user?.id;
    if (post.id != id)
        return comment != undefined && above.includes(post.id)
            ? { ...post, tree_size: post.tree_size + 1 }
            : post;
    if (reactions != undefined) return { ...post, reactions };
    if (
        reaction != undefined &&
        !Object.values(post.reactions).some((users) => users.includes(userId))
    )
        return {
            ...post,
            reactions: {
                ...post.reactions,
                [reaction]: (post.reactions[reaction] || []).concat(userId),
            },
        };
    if (comment != undefined && !post.children.includes(comment))
        return {
            ...post,
            children: post.children.concat(comment),
            tree_size: post.tree_size + 1,
            watchers: post.watchers.includes(userId)
                ? post.watchers
                : post.watchers.concat(userId),
        };
    return post;
};

// The posts made on this page a moment ago. A read can be a moment behind the write.
const justMade = new Map<PostId, number>();

export const postMade = (id: PostId) => justMade.set(id, Date.now());

// A post or comment whose sending got no answer may have been made all the same. Such a sending
// is remembered, over a reload too, and the next SEND at the same place first looks whether the
// text is there already. So nothing is made twice because an answer got lost. Looking only reads;
// when it can't tell, the member is told so and nothing is sent.
type Unanswered = {
    user: UserId;
    // The post a comment belongs to; null for a post.
    parent: PostId | null;
    // How many posts and comments the member had before, and the newest one made on this page.
    count: number;
    newest: number;
    at: number;
};
const UNANSWERED = "unanswered_sends";
const UNANSWERED_FOR_MS = 24 * 3600 * 1000;
export const NO_ANSWER_YET =
    "No answer came back, so nobody knows yet whether this was sent. Tap SEND again in a moment: the app looks for it first and doesn't send it twice.";
export const STILL_NO_ANSWER =
    "There is still no answer from the app, so nothing was sent. Please try again in a moment.";
let newestOwnPost = -1;
// For a browser that keeps nothing.
let unansweredHere: Unanswered[] = [];

const unanswered = (): Unanswered[] => {
    let marks = unansweredHere;
    try {
        const kept = JSON.parse(localStorage.getItem(UNANSWERED) || "null");
        if (Array.isArray(kept)) marks = kept;
    } catch (_) {}
    return marks.filter(
        (mark) =>
            mark &&
            typeof mark.count == "number" &&
            typeof mark.newest == "number" &&
            Date.now() - mark.at < UNANSWERED_FOR_MS,
    );
};

const keepUnanswered = (marks: Unanswered[]) => {
    unansweredHere = marks.slice(-20);
    try {
        if (unansweredHere.length)
            localStorage.setItem(UNANSWERED, JSON.stringify(unansweredHere));
        else localStorage.removeItem(UNANSWERED);
    } catch (_) {}
};

// Looks for a post or comment of the member with this text that was made after the mark.
// "unknown": the app gave no answer.
const lookForSent = async (
    text: string,
    mark: Unanswered,
): Promise<PostId | "absent" | "unknown"> => {
    const account = await window.api.read<any>("user", []);
    if (!account?.value) return "unknown";
    const made = Number(account.value.num_posts) - mark.count;
    if (!(made > 0)) return "absent";
    const posts = await window.api.query<Post[]>(
        "user_posts",
        window.user.name,
        0,
        0,
    );
    if (!posts) return "unknown";
    const post = posts
        .slice(0, made)
        .find(
            (post) =>
                post.user == mark.user &&
                post.id > mark.newest &&
                (post.parent ?? null) == mark.parent &&
                post.body == text,
        );
    return post ? post.id : "absent";
};

// Sends a post or comment and returns its number, or null if it wasn't made or nobody knows; the
// member is told then. `send` returns the app's answer.
export const sendOnce = async (
    text: string,
    parent: PostId | undefined,
    send: () => Promise<any>,
): Promise<PostId | null> => {
    const user = window.user.id;
    const place = parent ?? null;
    const here = (mark: Unanswered) =>
        mark.user == user && mark.parent == place;
    const settled = () => keepUnanswered(unanswered().filter((m) => !here(m)));

    let mark = unanswered().find(here);
    if (mark) {
        const seen = await lookForSent(text, mark);
        if (seen == "unknown") {
            showError(STILL_NO_ANSWER);
            return null;
        }
        if (seen != "absent") {
            settled();
            showNote("This was sent already, so it wasn't sent again.");
            return seen;
        }
    }

    const count = window.user.num_posts;
    const result = await send();
    if (result && "Ok" in result) {
        const id = Number(result.Ok);
        newestOwnPost = Math.max(newestOwnPost, id);
        if (mark) settled();
        return id;
    }
    if (result?.Err && result.Err != UNCLEAR_RESULT) {
        showError(result.Err);
        return null;
    }

    if (!mark) {
        mark = {
            user,
            parent: place,
            count,
            newest: newestOwnPost,
            at: Date.now(),
        };
        keepUnanswered([...unanswered(), mark]);
    }
    // The call can still be on its way, so one look isn't enough.
    for (let attempt = 0; attempt < 3; attempt++) {
        if (attempt > 0)
            await new Promise((resolve) => setTimeout(resolve, 2000));
        const seen = await lookForSent(text, mark);
        if (seen != "unknown" && seen != "absent") {
            settled();
            return seen;
        }
    }
    showError(NO_ANSWER_YET);
    return null;
};

// A post that was asked for inside its thread (by a notification or from the inbox) is shown in the
// middle of the screen and kept there while the page above it still grows: pictures take their
// space only when they arrive. It is let go when the reader touches the page, when the page is
// left, or once everything is there. A post that is on the screen anyway isn't moved.
const KEEP_IN_VIEW_MS = 12000;
const IN_VIEW_QUIET_MS = 1500;
const IN_VIEW_EDGE = 12;
const holdInView = (element: HTMLElement) => {
    const page = element.closest<HTMLElement>("#stack > div");
    const started = Date.now();
    let moved = started;
    let room = 0;
    let over = false;
    const inputs = ["touchstart", "wheel", "keydown", "mousedown"];
    const stop = () => {
        over = true;
        inputs.forEach((name) => window.removeEventListener(name, stop, true));
    };
    inputs.forEach((name) =>
        window.addEventListener(name, stop, { capture: true, passive: true }),
    );
    const place = () => {
        if (over) return;
        if (
            !page ||
            !element.isConnected ||
            !element.offsetParent ||
            page.dataset.leaving
        )
            return stop();
        // The post itself counts, not the comments that may open under it.
        const post =
            element.querySelector<HTMLElement>(":scope > .post_box") || element;
        const box = post.getBoundingClientRect();
        const screen = window.innerHeight;
        const top = box.top + window.scrollY;
        const wanted =
            top + box.height <= screen
                ? 0
                : Math.max(
                      0,
                      Math.round(
                          top -
                              Math.max(IN_VIEW_EDGE, (screen - box.height) / 2),
                      ),
                  );
        // A page that ends right after the post can't be moved that far: it gets the room it lacks.
        const height = document.documentElement.scrollHeight - room;
        const lack = Math.max(0, Math.ceil(wanted - (height - screen)));
        if (lack != room) {
            room = lack;
            page.style.paddingBottom = room ? `${room}px` : "";
        }
        if (Math.abs(window.scrollY - wanted) > 1) {
            window.scrollTo({ top: wanted, behavior: "instant" });
            moved = Date.now();
        }
        const now = Date.now();
        const settled =
            now - moved > IN_VIEW_QUIET_MS &&
            Array.from(page.querySelectorAll("img")).every(
                (picture) => picture.complete || picture.loading == "lazy",
            );
        if (settled || now - started > KEEP_IN_VIEW_MS) return stop();
        requestAnimationFrame(place);
    };
    place();
};

export const PostView = ({
    id,
    data,
    version,
    isFeedItem,
    repost,
    prime,
    classNameArg,
    isCommentView,
    isThreadView,
    isJournalView,
    focused,
    highlighted = [],
    level = 0,
    linksOnly,
}: {
    id: PostId;
    data?: Post;
    version?: number;
    isFeedItem?: boolean;
    repost?: boolean;
    prime?: boolean;
    classNameArg?: string;
    isCommentView?: boolean;
    isThreadView?: boolean;
    isJournalView?: boolean;
    focused?: boolean;
    highlighted?: PostId[];
    level?: number;
    // For posts shown to people who didn't ask for them, see `Content`.
    linksOnly?: boolean;
}) => {
    const [post, setPost] = React.useState(data);
    const [body, setBody] = React.useState(data ? bodyOf(data, version) : "");
    const [urls, setUrls] = React.useState(data ? filesToUrls(data.files) : {});
    const [notFound, setNotFound] = React.useState(false);
    const [noAnswer, setNoAnswer] = React.useState(false);
    const [hidden, setHidden] = React.useState(false);
    const [showComments, toggleComments] = React.useState(!!prime);
    const [showInfo, toggleInfo] = React.useState(false);
    const [safeToOpen, setSafeToOpen] = React.useState(false);
    const [showExpandButton, setShowExpandButton] = React.useState(false);
    const [commentIncoming, setCommentIncoming] = React.useState(false);

    const refPost = React.useRef();
    const refArticle = React.useRef();
    const opened = React.useRef(false);
    const broughtIntoView = React.useRef(false);

    const readPost = () => window.api.query<Post[]>("posts", [id]);
    const loadData = async (preloadedData?: Post) => {
        setNoAnswer(false);
        let answer = preloadedData ? [preloadedData] : await readPost();
        for (
            let attempt = 0;
            !answer?.length &&
            attempt < 3 &&
            Date.now() - (justMade.get(id) || 0) < 30000;
            attempt++
        ) {
            await new Promise((resolve) => setTimeout(resolve, 1000));
            answer = await readPost();
        }
        // No answer is not the same as no such post.
        if (!answer) {
            setNoAnswer(true);
            return;
        }
        const data = answer[0];
        if (!data) {
            setNotFound(true);
            return;
        }
        if (!preloadedData) expandUser(data);

        setBody(bodyOf(data, version));
        // The same addresses keep their object: a new one would draw the text again and start
        // its videos anew.
        const nextUrls = filesToUrls(data.files);
        setUrls((urls) => (sameUrls(urls, nextUrls) ? urls : nextUrls));
        setPost(data);
        // I truly do not understand why this is needed on post pages,
        // but without it, the post page opened from a feed scrolled down
        // is displayed as scrolled down too. A later reload of the post leaves the place alone.
        if (prime && !opened.current) window.scrollTo(0, 0);
        opened.current = true;
    };

    React.useEffect(() => {
        loadData(data);
    }, [id, version, data]);

    // The width of the post is known once it is drawn, `showCarret` needs it.
    const [, setMeasured] = React.useState(false);
    const drawn = !!post;
    React.useEffect(() => {
        if (drawn) setMeasured(true);
    }, [drawn]);

    // The tab is named once per post and only by the page on the screen: a page that lies under
    // another one is drawn again too, for example when its post arrives late.
    const authorName = post?.userObject.name;
    React.useEffect(() => {
        const box: any = refPost.current;
        if (prime && post && box?.offsetParent)
            setTitle(`Post #${post.id} by @${authorName}`);
    }, [prime, post?.id, authorName]);

    React.useEffect(() => {
        const article: any = refArticle.current;
        if (prime || !article) return;
        // A text is cut off when it is taller than its height limit. It can get there later too,
        // when its pictures arrive.
        const check = () => {
            const limit = parseFloat(getComputedStyle(article).maxHeight);
            const overflowing = article.scrollHeight > Math.ceil(limit);
            article.classList.toggle("overflowing", overflowing);
            setShowExpandButton(overflowing);
        };
        check();
        const observer = new ResizeObserver(check);
        observer.observe(article);
        return () => observer.disconnect();
    }, [post, body, safeToOpen]);

    // The newest `loadData`, for the listener below.
    const reload = React.useRef(loadData);
    reload.current = loadData;
    // Set while this view tells the others about a change it has read already.
    const ownChange = React.useRef(false);
    const tellOtherViews = () => {
        if (!post) return;
        ownChange.current = true;
        announce(post, { stored: true });
        ownChange.current = false;
    };

    React.useEffect(() => {
        const listener = (event: Event) => {
            const change = (event as CustomEvent<PostChange>).detail;
            if (change.stored) {
                if (change.id == id && !ownChange.current) reload.current();
                return;
            }
            setPost((post) => post && withChange(post, change));
        };
        window.addEventListener(POST_CHANGED, listener);
        return () => window.removeEventListener(POST_CHANGED, listener);
    }, [id]);

    if (!post) {
        if (noAnswer)
            return (
                <div
                    className="text_centered vertically_spaced"
                    data-meta="skipClicks"
                >
                    <div className="bottom_half_spaced">Couldn't load.</div>
                    <button className="active" onClick={() => loadData()}>
                        TRY AGAIN
                    </button>
                </div>
            );
        if (notFound)
            return repost ? (
                <div className="text_centered vertically_spaced">
                    This post isn't available.
                </div>
            ) : (
                <NotFound />
            );
        return <Loading />;
    }

    parents.set(post.id, post.parent);

    const commentSubmissionCallback = async (
        comment: string,
        blobs: [string, Uint8Array][],
    ) => {
        if (!fitsOneMessage("comment", [comment], blobs)) return false;
        const commentId = await sendOnce(comment, post.id, () =>
            window.api.add_post(comment, blobs, [post.id], [], []),
        );
        if (commentId == null) return false;
        // A comment found after a lost answer can be in the list already.
        if (!post.children.includes(commentId)) {
            post.children.push(commentId);
            post.tree_size += 1;
        }
        // The backend makes everybody who comments a watcher of the post.
        if (!post.watchers.includes(window.user.id))
            post.watchers.push(window.user.id);
        setPost({ ...post });
        announce(post, { comment: commentId });
        // The cost went off the credits: the account is read again.
        window.reloadUser();
        toggleInfo(false);
        toggleComments(true);
        return true;
    };

    const showCarret =
        level > ((refPost.current as any)?.clientWidth > 900 ? 13 : 5);
    const goInside = (e: any, force?: boolean) => {
        if (
            !force &&
            // Selected text is clicked
            ((window.getSelection() || "").toString().length > 0 ||
                prime ||
                ["A", "IMG", "INPUT"].includes(e.target.tagName) ||
                skipClicks(e.target))
        )
            return;
        openPage(`#/post/${post.id}`);
    };

    const react = (id: number) => {
        if (!window.user) return;
        let userId = window.user?.id;
        if (post.user == userId) return;
        if (!(id in post.reactions)) {
            post.reactions[id] = [];
        }
        let users = post.reactions[id];
        if (
            Object.values(post.reactions)
                .reduce((acc, users) => acc.concat(users), [])
                .includes(userId)
        ) {
            return;
        }
        window.api.call<any>("react", post.id, id).then(async (response) => {
            if (!response || "Err" in response) {
                showError(response ? response.Err : "No answer");
                // The reaction was drawn ahead of the answer. All views of the post go back
                // to what is really there, or at least to how it was before.
                let reactions = (await loadPosts([post.id])).pop()?.reactions;
                if (!reactions) {
                    reactions = {};
                    for (const id in post.reactions)
                        reactions[Number(id)] = post.reactions[id].filter(
                            (user) => user != userId,
                        );
                }
                announce(post, { reactions });
            }
            window.reloadUser();
        });
        users.push(userId);
        setPost({ ...post });
        announce(post, { reaction: id });
        toggleInfo(commentIncoming);
    };

    const expanded = focused || (!isFeedItem && !repost) || isThreadView;
    const costTable = reactionCosts();
    const isInactive =
        objectReduce(
            post.reactions,
            (acc, id, users) => acc + costTable[id as any] * users.length,
            0,
        ) < 0 || post.userObject.rewards < 0;
    const user = window.user;
    const showReport =
        post.report && !post.report.closed && user && user.arbiter;
    const deleted = post.hashes.length > 0;
    const isComment = !isRoot(post);
    const commentAsPost = isComment && !isCommentView;
    const realmPost =
        (!isComment || !isCommentView) &&
        post.realm &&
        post.realm != currentRealm();
    const realmAccessError =
        user && post.realm
            ? noiseControlBanner("realm", getRealmsData(post.realm)[2], user)
            : null;
    const postCreated =
        post.patches.length > 0 ? post.patches[0][0] : post.timestamp;
    const isNSFW =
        body.toLowerCase().includes("#nsfw") && isFeedItem && !safeToOpen;
    const versionSpecified = version != undefined && !isNaN(version);
    version =
        !versionSpecified && post.patches.length > 0
            ? post.patches.length
            : version;
    const time = timeAgo(postCreated, false, isJournalView ? "long" : "short");
    const createdRecently =
        Number(new Date()) - Number(postCreated) / 1000000 < 30 * 60 * 1000;
    // New since the last visit, which only a signed-in person has, or made a moment ago.
    const newPost =
        (window.user &&
            (highlighted.includes(post.id) ||
                postCreated > window.lastVisit)) ||
        createdRecently;
    const blogTitle =
        prime && body.length > 750 && body.startsWith("# ")
            ? {
                  author: post.userObject.name,
                  realm: post.realm,
                  created: postCreated,
                  length: body.length,
              }
            : undefined;

    const showExtension = !isNSFW && post.extension && !repost;

    if (hidden) return null;

    return (
        <div
            ref={(element) => {
                // A focused post is brought into view once, when it is first drawn.
                if (element && focused && !broughtIntoView.current) {
                    broughtIntoView.current = true;
                    holdInView(element);
                }
            }}
            className={classNameArg}
            data-testid="post-body"
        >
            {showReport && post.report && (
                <ReportBanner
                    id={post.id}
                    reportArg={post.report}
                    domain="post"
                />
            )}
            <div
                ref={refPost as any}
                className={`post_box ${isInactive ? "inactive" : ""} ${
                    prime ? "prime" : "clickable"
                }`}
            >
                {!blogTitle && (
                    <div className="post_head row_container vcentered">
                        {commentAsPost && (
                            <a
                                className="reply_tag"
                                href={`#/thread/${post.id}`}
                            >
                                &#9664; REPLY
                            </a>
                        )}
                        <UserLink
                            classNameArg="left_well_spaced right_half_spaced"
                            id={post.user}
                            profile={true}
                            pfp={true}
                        />
                        <span className="right_half_spaced">&middot;</span>
                        <div className="no_wrap vcentered">
                            {time}
                            {newPost && (
                                <New classNameArg="left_half_spaced accent" />
                            )}
                        </div>
                        <div className="max_width_col"></div>
                        {realmPost && post.realm && (
                            <RealmSpan
                                name={post.realm}
                                classNameArg="realm_tag"
                            />
                        )}
                    </div>
                )}
                {isNSFW && (
                    <div
                        className="nsfw x_large_text"
                        onClick={() => setSafeToOpen(true)}
                    >
                        NSFW
                    </div>
                )}
                {deleted && (
                    <div className="deleted small_text">
                        <h3>Post deleted</h3>
                        <ol>
                            {post.hashes.map((hash) => (
                                <li key={hash}>
                                    <code>
                                        {bigScreen() ? hash : hash.slice(0, 16)}
                                    </code>
                                </li>
                            ))}
                        </ol>
                    </div>
                )}
                {!isNSFW && (
                    <article
                        ref={refArticle as unknown as any}
                        onClick={(e) => goInside(e)}
                    >
                        <Content
                            blogTitle={blogTitle}
                            post={true}
                            value={body}
                            collapse={!expanded}
                            urls={urls}
                            linksOnly={linksOnly}
                        />
                    </article>
                )}
                {showExpandButton && (
                    <ArrowDown onClick={() => openPage(`#/post/${post.id}`)} />
                )}
                {showExtension && "Poll" in post.extension && (
                    <PollView
                        poll={post.extension.Poll}
                        post_id={post.id}
                        created={postCreated}
                        linksOnly={linksOnly}
                    />
                )}
                {showExtension && "Repost" in post.extension && (
                    <PostView
                        id={post.extension.Repost}
                        repost={true}
                        isFeedItem={isFeedItem}
                        classNameArg="post_extension repost"
                        linksOnly={linksOnly}
                    />
                )}
                {showExtension && "Proposal" in post.extension && (
                    <ProposalView
                        postId={post.id}
                        id={post.extension.Proposal}
                        // Whoever votes starts watching; the call is a switch.
                        startWatching={() => {
                            if (post.watchers.includes(window.user.id)) return;
                            post.watchers.push(window.user.id);
                            window.api.call("toggle_following_post", post.id);
                        }}
                    />
                )}
                {!repost && (
                    <PostBar
                        post={post}
                        react={react}
                        showComments={showComments}
                        toggleComments={toggleComments}
                        showCarret={showCarret}
                        showInfo={showInfo}
                        toggleInfo={toggleInfo}
                        isThreadView={isThreadView}
                        goInside={goInside}
                    />
                )}
            </div>
            {showInfo && (
                <div className="left_half_spaced right_half_spaced top_spaced">
                    {user && (
                        <>
                            {realmAccessError}
                            {!realmAccessError && (
                                <Form
                                    submitCallback={commentSubmissionCallback}
                                    postId={post.id}
                                    writingCallback={() =>
                                        setCommentIncoming(true)
                                    }
                                    comment={true}
                                />
                            )}
                        </>
                    )}
                    <PostInfo
                        post={post}
                        reactions={post.reactions}
                        version={version}
                        versionSpecified={versionSpecified}
                        postCreated={postCreated}
                        callback={async () => {
                            await loadData();
                            tellOtherViews();
                        }}
                        realmMoveOutCallback={() => {
                            setHidden(true);
                            tellOtherViews();
                        }}
                    />
                </div>
            )}
            {(showComments || prime) && post.children.length > 0 && (
                <Comments
                    heartbeat={`${post.id}_${
                        Object.keys(post.children).length
                    }_${showComments}`}
                    level={level + 1}
                    loader={async () =>
                        await window.api.query("posts", post.children)
                    }
                />
            )}
        </div>
    );
};

const Comments = ({
    heartbeat,
    level,
    loader,
}: {
    heartbeat: any;
    level: number;
    loader: () => Promise<Post[] | null>;
}) => {
    const [posts, setPosts] = React.useState<Post[]>([]);
    const [loading, setLoading] = React.useState(false);
    const [noAnswer, setNoAnswer] = React.useState(false);
    const loadPosts = async () => {
        setLoading(true);
        const comments = await loader();
        // No answer leaves the comments on the screen as they are.
        if (comments) setPosts(comments.map(expandUser));
        setNoAnswer(!comments);
        setLoading(false);
    };

    React.useEffect(() => {
        loadPosts();
    }, [heartbeat]);

    if (loading && posts.length == 0) return <Loading />;

    return (
        <>
            <ul
                style={{ marginLeft: level == 1 ? "0.5em" : undefined }}
                className="comments top_framed"
            >
                {posts.map((post) => (
                    <li key={post.id}>
                        <PostView
                            id={post.id}
                            level={level + 1}
                            data={post}
                            classNameArg="comment"
                            isCommentView={true}
                        />
                    </li>
                ))}
            </ul>
            {loading && <Loading />}
            {noAnswer && !loading && (
                <div className="text_centered vertically_spaced">
                    <div className="bottom_half_spaced">Couldn't load.</div>
                    <button className="active" onClick={loadPosts}>
                        TRY AGAIN
                    </button>
                </div>
            )}
        </>
    );
};

const PostInfo = ({
    post,
    reactions,
    version,
    postCreated,
    callback,
    versionSpecified,
    realmMoveOutCallback,
}: {
    post: Post;
    reactions: { [id: number]: UserId[] };
    version?: number;
    postCreated: BigInt;
    callback: () => Promise<void>;
    realmMoveOutCallback: () => void;
    versionSpecified?: boolean;
}) => {
    const postAuthor = window.user?.id == post.userObject.id;
    const realmController =
        window.user &&
        post.realm &&
        window.user.controlled_realms.includes(post.realm);
    const { token_symbol, token_decimals } = window.backendCache.config;
    return (
        <>
            <div className="row_container top_spaced">
                <ShareButton
                    text={!window.user}
                    classNameArg="max_width_col"
                    url={`${post.parent ? "thread" : "post"}/${post.id}${
                        versionSpecified ? "/" + version : ""
                    }`}
                    title={`Post ${post.id} on ${window.backendCache.config.name}`}
                />
                {window.user && (
                    <>
                        <ToggleButton
                            onTitle="Unwatch post"
                            offTitle="Watch post"
                            classNameArg="max_width_col"
                            offLabel={<Bell />}
                            onLabel={<BellOff classNameArg="accent" />}
                            currState={() =>
                                post.watchers.includes(window.user?.id)
                            }
                            toggler={() => {
                                // The switch is remembered for the next time this menu opens.
                                const { watchers } = post;
                                const index = watchers.indexOf(window.user.id);
                                if (index < 0) watchers.push(window.user.id);
                                else watchers.splice(index, 1);
                                window.api.call(
                                    "toggle_following_post",
                                    post.id,
                                );
                            }}
                        />
                        <button
                            title="Repost"
                            className="max_width_col"
                            onClick={() => {
                                // Whoever reposts starts watching; the call is a switch.
                                if (!post.watchers.includes(window.user.id)) {
                                    post.watchers.push(window.user.id);
                                    window.api.call(
                                        "toggle_following_post",
                                        post.id,
                                    );
                                }
                                location.href = `/#/new/repost/${post.id}`;
                            }}
                        >
                            <Repost />
                        </button>
                        <ToggleButton
                            offTitle="Bookmark post"
                            onTitle="Remove from bookmarks"
                            classNameArg="max_width_col "
                            offLabel={<Save />}
                            onLabel={<Unsave classNameArg="accent" />}
                            currState={() =>
                                window.user.bookmarks.includes(post.id)
                            }
                            toggler={() =>
                                switchCall("toggle_bookmark", post.id)
                            }
                            testId="bookmark-post"
                        />
                        <ButtonWithLoading
                            title="Tip"
                            classNameArg="max_width_col"
                            onClick={async () => {
                                const sent = await sendTip({
                                    id: post.id,
                                    author: post.userObject.name,
                                });
                                if (sent) await callback();
                            }}
                            label={<Coin />}
                        />
                        {realmController && isRoot(post) && (
                            <ButtonWithLoading
                                title="Remove from realm"
                                classNameArg="max_width_col"
                                onClick={async () => {
                                    const reason = prompt(
                                        "Please specify the reason for moving the post out of its realm.",
                                        "rules violation",
                                    );
                                    if (!reason) return;
                                    const response = await window.api.call<any>(
                                        "realm_clean_up",
                                        post.id,
                                        reason,
                                    );
                                    if (!failed(response))
                                        realmMoveOutCallback();
                                }}
                                label={<Close />}
                            />
                        )}
                        {!postAuthor && (
                            <FlagButton id={post.id} domain="post" />
                        )}
                        {postAuthor && (
                            <>
                                {post.hashes.length == 0 && (
                                    <ButtonWithLoading
                                        title="Delete post"
                                        classNameArg="max_width_col"
                                        onClick={async () => {
                                            const {
                                                post_cost,
                                                post_deletion_penalty_factor,
                                            } = window.backendCache.config;
                                            const cost =
                                                objectReduce(
                                                    reactions,
                                                    (
                                                        acc: number,
                                                        id: string,
                                                        users: UserId[],
                                                    ) => {
                                                        const costTable =
                                                            reactionCosts();
                                                        let cost =
                                                            costTable[
                                                                parseInt(id)
                                                            ];
                                                        return (
                                                            acc +
                                                            (cost > 0
                                                                ? cost
                                                                : 0) *
                                                                users.length
                                                        );
                                                    },
                                                    0,
                                                ) +
                                                post_cost +
                                                post.tree_size *
                                                    post_deletion_penalty_factor;
                                            if (
                                                !confirm(
                                                    `Please confirm the post deletion: it will costs ${cost} credits.`,
                                                )
                                            )
                                                return;
                                            let current = post.body;
                                            const versions = [current];
                                            for (
                                                let i = post.patches.length - 1;
                                                i >= 0;
                                                i--
                                            ) {
                                                const [_timestamp, patch] =
                                                    post.patches[i];
                                                current = applyPatch(
                                                    current,
                                                    patch,
                                                )[0];
                                                versions.push(current);
                                            }
                                            versions.reverse();
                                            let response =
                                                await window.api.call<any>(
                                                    "delete_post",
                                                    post.id,
                                                    versions,
                                                );
                                            if ("Err" in response) {
                                                showError(response.Err);
                                            } else await callback();
                                        }}
                                        label={<Trash />}
                                    />
                                )}
                                {post.hashes.length == 0 && (
                                    <button
                                        title="Edit"
                                        className="max_width_col"
                                        onClick={() =>
                                            (location.href = `/#/edit/${post.id}`)
                                        }
                                    >
                                        <Edit />
                                    </button>
                                )}
                            </>
                        )}
                    </>
                )}
            </div>
            <div
                style={{ paddingBottom: "1em" }}
                className="small_text top_spaced bottom_spaced"
            >
                <b>CREATED</b>:{" "}
                {new Date(Number(postCreated) / 1000000).toLocaleString()}
                {post.patches.length > 0 && (
                    <div>
                        <b>VERSIONS</b>:{" "}
                        {commaSeparated(
                            post.patches
                                .concat([[post.timestamp, ""]])
                                .map(([timestamp, _], v) =>
                                    version == v ? (
                                        `${version} (${timeAgo(timestamp)})`
                                    ) : (
                                        <span key={v}>
                                            <a
                                                href={`/#/post/${post.id}/${v}`}
                                            >{`${v}`}</a>{" "}
                                            ({timeAgo(timestamp)})
                                        </span>
                                    ),
                                ),
                        )}
                    </div>
                )}
                {post.watchers.length > 0 && (
                    <div>
                        <b>WATCHERS</b>:{" "}
                        {commaSeparated(
                            post.watchers.map((id) => (
                                <UserLink key={id} id={id} />
                            )),
                        )}
                    </div>
                )}
                {post.tips.length > 0 && (
                    <div>
                        <b>{token_symbol} TIPS</b>:{" "}
                        {commaSeparated(
                            post.tips.map(([id, tip]) => (
                                <span key={id + Number(tip)}>
                                    <code>
                                        {tokens(Number(tip), token_decimals)}
                                    </code>{" "}
                                    from {<UserLink id={id} profile={true} />}
                                </span>
                            )),
                        )}
                    </div>
                )}
                {Object.keys(reactions).length > 0 && (
                    <div className="top_spaced">
                        {Object.entries(reactions).map(([reactId, users]) => (
                            <div key={reactId} className="bottom_half_spaced">
                                {reaction2icon(Number(reactId))}{" "}
                                {commaSeparated(
                                    users.map((id) => (
                                        <UserLink
                                            key={id}
                                            id={id}
                                            profile={true}
                                        />
                                    )),
                                )}
                            </div>
                        ))}
                    </div>
                )}
            </div>
        </>
    );
};

let reactionIndicatorWidth = 0;
let progressInterval: any = null;
let timeStart: any = null;
let scrollStart = 0;

// Whether the page was moved since a button was pressed: the touch was meant for scrolling then.
const pageMoved = () => Math.abs(window.scrollY - scrollStart) > 5;

// Whether a finger that went down on a button isn't on it anymore.
const leftButton = (event: React.TouchEvent) => {
    const touch = event.touches[0];
    const box = event.currentTarget.getBoundingClientRect();
    return (
        !touch ||
        touch.clientX < box.left ||
        touch.clientX > box.right ||
        touch.clientY < box.top ||
        touch.clientY > box.bottom
    );
};

const PostBar = ({
    post,
    react,
    showInfo,
    toggleInfo,
    showComments,
    toggleComments,
    isThreadView,
    goInside,
    showCarret,
}: {
    post: Post;
    react: (id: number) => void;
    showInfo: boolean;
    toggleInfo: (flag: boolean) => void;
    showComments: boolean;
    toggleComments: (flag: boolean) => void;
    isThreadView?: boolean;
    goInside: (arg: any, flag?: boolean) => void;
    showCarret: boolean;
}) => {
    const [showEmojis, setShowEmojis] = React.useState(false);
    const [showHint, setShowHint] = React.useState(false);
    const replies = post.tree_size;
    // @ts-ignore
    const users: UserId[] = [].concat(...Object.values(post.reactions));
    let user = window.user;
    const cantReact =
        !user || users.includes(user?.id) || post.user == user?.id;
    const updatedRecently =
        Number(new Date()) - Number(post.tree_update) / 1000000 <
        30 * 60 * 1000;
    const newComments =
        window.user && (post.tree_update > window.lastVisit || updatedRecently);
    const ref = React.useRef(null);
    // Nothing is left to pick once the reaction is there, placed in another view of the post
    // for example.
    React.useEffect(() => {
        if (cantReact) setShowEmojis(false);
    }, [cantReact]);
    // An emptied or unreadable time must not place a reaction at the first touch.
    const chosen = user?.settings.tap_and_hold;
    const delay = isHoldTime(chosen) ? Number(chosen) : HOLD_MS;

    const stopGauge = () => {
        clearInterval(progressInterval);
        reactionIndicatorWidth = 0;
        // @ts-ignore
        ref.current?.style.width = 0;
    };

    const unreact = () => {
        if (Number(new Date()) - timeStart < delay && !pageMoved()) {
            setShowHint(true);
            setTimeout(() => setShowHint(false), 1000);
        }
        stopGauge();
        setShowEmojis(false);
    };

    // The finger or the mouse left the button, or the page was moved: nothing is placed and no
    // hint is shown.
    const cancelReact = () => {
        timeStart = null;
        stopGauge();
    };

    const delayedReact = (id: number) => {
        if (cantReact) return;
        if (delay <= 50) {
            react(id);
            unreact();
            return;
        }
        stopGauge();
        timeStart = new Date();
        scrollStart = window.scrollY;
        progressInterval = setInterval(() => {
            if (pageMoved()) {
                cancelReact();
                return;
            }
            reactionIndicatorWidth += 100 / (delay / 50);
            // @ts-ignore
            ref.current?.style.width =
                Math.min(100, reactionIndicatorWidth) + "%";
            if (reactionIndicatorWidth > 100) {
                react(id);
                unreact();
            }
        }, 50);
    };

    return (
        <>
            <div
                ref={ref}
                className="active"
                style={{ height: "1px", width: 0 }}
            ></div>
            <div className="post_bar vcentered smaller_text">
                {showHint && (
                    <div
                        className="max_width_col"
                        style={{ textAlign: "left", opacity: 0.7 }}
                    >
                        TAP AND HOLD!
                    </div>
                )}
                {showEmojis && !showHint && (
                    <ReactionPicker
                        react={delayedReact}
                        unreact={unreact}
                        cancel={cancelReact}
                    />
                )}
                {!showEmojis && !showHint && (
                    <Reactions
                        reactionsMap={post.reactions}
                        react={delayedReact}
                        unreact={unreact}
                        cancel={cancelReact}
                    />
                )}
                {!cantReact && (
                    <IconToggleButton
                        pressed={showEmojis}
                        onClick={() => setShowEmojis(!showEmojis)}
                        testId="reaction-picker"
                        title="React"
                        icon={<More />}
                    />
                )}
                {!showEmojis && (
                    <>
                        {post.tips.length > 0 && (
                            <Coin classNameArg="accent right_quarter_spaced" />
                        )}
                        {post.reposts.length > 0 && (
                            <IconToggleButton
                                title="Reposts"
                                onClick={() =>
                                    (location.href = `#/reposts/${post.id}`)
                                }
                                icon={
                                    <>
                                        <Repost classNameArg="right_quarter_spaced" />
                                        {post.reposts.length}
                                    </>
                                }
                            />
                        )}
                        {replies > 0 && !isThreadView && (
                            <IconToggleButton
                                pressed={showComments}
                                testId="post-comments-toggle"
                                title="Comments"
                                onClick={
                                    showCarret
                                        ? (event) => goInside(event, true)
                                        : () => {
                                              toggleInfo(false);
                                              toggleComments(!showComments);
                                          }
                                }
                                icon={
                                    <>
                                        <Comment
                                            classNameArg={`right_quarter_spaced ${
                                                newComments
                                                    ? "accent"
                                                    : undefined
                                            }`}
                                        />
                                        {replies}
                                    </>
                                }
                            />
                        )}
                        {!isThreadView && !showCarret && (
                            <BurgerButton
                                onClick={() => {
                                    toggleInfo(!showInfo);
                                    toggleComments(false);
                                }}
                                pressed={showInfo}
                                testId="post-info-toggle"
                            />
                        )}
                        {(isThreadView || showCarret) && (
                            <button
                                className="reaction_button unselected"
                                title="Open"
                                onClick={(e) => goInside(e)}
                            >
                                <CarretRight />
                            </button>
                        )}
                    </>
                )}
            </div>
        </>
    );
};

export const ReactionPicker = ({
    react,
    unreact,
    cancel,
}: {
    react: (id: number) => void;
    unreact: () => void;
    cancel: () => void;
}) => (
    <div
        className={`max_width_col ${
            bigScreen() ? "row_container" : "emoji_table"
        }`}
        style={{
            justifyContent: "flex-start",
            padding: "0.5em",
        }}
    >
        {window.backendCache.config.reactions.map(([reactId, rewards]) => (
            <button
                key={reactId}
                title={`Reward points: ${rewards}`}
                className="medium_text reaction_button unselected centered"
                onMouseDown={(event) => event.button == 0 && react(reactId)}
                onMouseUp={unreact}
                onMouseLeave={cancel}
                onTouchStart={() => react(reactId)}
                onTouchEnd={unreact}
                onTouchMove={(event) => leftButton(event) && cancel()}
                onTouchCancel={cancel}
                data-testid="reaction-picker"
            >
                {reaction2icon(Number(reactId))}
            </button>
        ))}
    </div>
);

export const Reactions = ({
    reactionsMap,
    react,
    unreact,
    cancel,
}: {
    reactionsMap: { [id: number]: UserId[] };
    react: (id: number) => void;
    unreact: () => void;
    cancel: () => void;
}) => {
    const entries = Object.entries(reactionsMap);
    return (
        <div
            className="max_width_col row_container"
            style={{ justifyContent: "flex-start" }}
        >
            {entries.map(([reactId, users]) => {
                const reacted = users.includes(window.user?.id);
                return (
                    <button
                        key={reactId}
                        className={
                            "reaction_button " +
                            (reacted ? "selected" : "unselected")
                        }
                        onMouseDown={(event) =>
                            event.button == 0 && react(parseInt(reactId))
                        }
                        onMouseUp={unreact}
                        onMouseLeave={cancel}
                        onTouchStart={() => react(parseInt(reactId))}
                        onTouchEnd={unreact}
                        onTouchMove={(event) => leftButton(event) && cancel()}
                        onTouchCancel={cancel}
                        data-testid={reactId + "-reaction"}
                    >
                        <span className="medium_text right_quarter_spaced">
                            {reaction2icon(Number(reactId))}
                        </span>
                        {users.length}
                    </button>
                );
            })}
        </div>
    );
};

const skipClicks = (elem: HTMLElement | null): boolean =>
    elem != null &&
    (elem.dataset["meta"] == "skipClicks" || skipClicks(elem.parentElement));

const objectReduce = (
    obj: any,
    f: (acc: number, key: string, val: UserId[]) => number,
    initVal: number,
) => Object.keys(obj).reduce((acc, key) => f(acc, key, obj[key]), initVal);

const sameUrls = (a: { [id: string]: string }, b: { [id: string]: string }) => {
    const ids = Object.keys(a);
    return (
        ids.length == Object.keys(b).length && ids.every((id) => a[id] == b[id])
    );
};

export const filesToUrls = (files: { [id: string]: [number, number] }) =>
    Object.keys(files).reduce(
        (acc, key) => {
            const pos = key.lastIndexOf("@");
            const [id, bucketId] = [key.slice(0, pos), key.slice(pos + 1)];
            const [offset, len] = files[key];
            acc[id] = bucket_image_url(bucketId, offset, len);
            return acc;
        },
        {} as { [id: string]: string },
    );

function bucket_image_url(bucket_id: string, offset: number, len: number) {
    // Fall back to the mainnet if the local config doesn't contain the bucket.
    let fallback_to_mainnet = !window.backendCache.stats.buckets.find(
        ([id, _y]) => id == bucket_id,
    );
    let host =
        MAINNET_MODE || fallback_to_mainnet
            ? `https://${bucket_id}.raw.icp0.io`
            : `http://127.0.0.1:8080`;
    return (
        `${host}/image?offset=${offset}&len=${len}` +
        (MAINNET_MODE ? "" : `&canisterId=${bucket_id}`)
    );
}
