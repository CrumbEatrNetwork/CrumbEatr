import * as React from "react";
import ReactMarkdown from "react-markdown";
import { ArrowDown, externalImages, RealmSpan, timeAgo } from "./common";
import remarkGfm from "remark-gfm";
import { BlogTitle } from "./types";
import { previewImg } from "./image_preview";

export const CUT = "\n\n\n\n";

const splitParagraphsAndPics = (
    elems: JSX.Element[],
    isPic: (arg: JSX.Element) => boolean,
) => {
    const result = [];
    let chunk = [];
    for (let i in elems) {
        const elem = elems[i];
        if (isPic(elem)) {
            if (chunk.length) result.push(<p key={i}>{chunk}</p>);
            result.push(elem);
            chunk = [];
        } else {
            chunk.push(elem);
        }
    }
    if (chunk.length) result.push(<p key={"last"}>{chunk}</p>);
    return result;
};

const linkOrImageExp = /(!?\[.*?\]\(.*?\)|```.+?```|`.+?`)/gs;
const linkTagsAndUsers = (mdString: string) =>
    mdString
        .split(linkOrImageExp)
        .map((part) => {
            if (part.match(linkOrImageExp)) return part;
            return linkTagsAndUsersPart(part);
        })
        .join("");

const linkTokenExp =
    /(?<=\s|\(|^)(\/|\$[\p{Letter}\p{Mark}]|#|@)[\p{Letter}\p{Mark}|\d|\-|_|\.]*[\p{Letter}\p{Mark}|\d]/gu;
const linkTagsAndUsersPart = (value: string) => {
    const result = [];
    let match;
    let lastPos = 0;

    const tokenToHandle: { [token: string]: string } = {
        "@": "user",
        "#": "feed",
        $: "feed",
        "/": "realm",
    };

    while ((match = linkTokenExp.exec(value)) !== null) {
        result.push(value.slice(lastPos, match.index));
        let token = match[0];
        result.push(
            `[${token}](#/${tokenToHandle[token[0]]}/${token.slice(1)})`,
        );
        lastPos = linkTokenExp.lastIndex;
    }
    result.push(value.slice(lastPos));
    return result.join("");
};

export const Content = ({
    post,
    blogTitle,
    value = "",
    urls,
    collapse,
    preview,
    linksOnly,
    primeMode,
    classNameArg,
}: {
    post?: boolean;
    blogTitle?: BlogTitle;
    value: string;
    urls?: { [id: string]: string };
    collapse?: boolean;
    preview?: boolean;
    // For texts shown to people who didn't ask for them: nothing is loaded from other servers
    // without a click, so nobody can use them to find out IP addresses. Pictures of other servers
    // are shown by themselves only in posts, where they are counted and paid for.
    linksOnly?: boolean;
    primeMode?: boolean;
    classNameArg?: string;
}) => {
    const body = value;
    value = linkTagsAndUsers(value);

    if (!post)
        return (
            <div className={`selectable ${classNameArg}`}>
                <ReactMarkdown
                    components={
                        {
                            a: linkRenderer(preview || linksOnly),
                            img: OutsideImage,
                        } as unknown as any
                    }
                    children={value}
                    remarkPlugins={[remarkGfm]}
                />
            </div>
        );

    let cutPos = value.indexOf(CUT);
    let shortened = cutPos >= 0;
    let extValue: string = "";

    if (shortened) {
        extValue = value.slice(cutPos + CUT.length);
        value = value.slice(0, cutPos);
        if (preview) value += "\n\n- - -\n\n";
    }
    const complexPost = ["# ", "## ", "!["].some((pref) =>
        value.startsWith(pref),
    );
    const words = value.split(" ").length;
    const lines = value.split("\n").length;
    let className = classNameArg || "";
    if (primeMode && lines < 10 && !complexPost) {
        if (words < 50) className += " x_large_text";
        else if (words < 100) className += " enlarged_text";
    }

    return React.useMemo(() => {
        const images = linksOnly ? [] : externalImages(body).map(normalizeUrl);
        return (
            <>
                {markdownizer(
                    value,
                    urls || {},
                    images,
                    blogTitle,
                    preview,
                    className,
                    linksOnly,
                )}
                {shortened &&
                    (collapse ? (
                        <ArrowDown />
                    ) : (
                        markdownizer(
                            extValue,
                            urls || {},
                            images,
                            undefined,
                            preview,
                            undefined,
                            linksOnly,
                        )
                    ))}
            </>
        );
    }, [value, extValue, urls, collapse, linksOnly]);
};

// The markdown parser removes escapes from URLs and encodes special characters.
const normalizeUrl = (url: string) => {
    const unescaped = url
        .replace(/\\([!-\/:-@[-`{-~])/g, "$1")
        .replace(/&amp;/g, "&");
    try {
        // Encoded slashes have to stay encoded: they are not a part of the host.
        return decodeURI(unescaped);
    } catch (_) {
        return unescaped;
    }
};

const isALink = (val: string) =>
    val.match(/^https?:\/\/.+$/) || val.match(/^www\..+$/);

/**
 * Regex to match Twitter/X status URLs.
 * Captures tweet ID (digits only) in group 3.
 * Security: \d+ ensures only numeric IDs are extracted.
 */
const twitterLinkRegex =
    /https?:\/\/(twitter|x)\.com\/[^/]+\/status(es)?\/(\d+)(\?[^\s]*)?/i;

const extractTweetId = (value: unknown): string | null => {
    if (typeof value !== "string") return null;
    const match = value.match(twitterLinkRegex);
    return match ? match[3] : null;
};

const isInternal = (url: URL) =>
    window.backendCache.config.domains.some(
        (domain) =>
            url.hostname == domain || url.hostname.endsWith(`.${domain}`),
    );

// Returns the host of an external link if its label doesn't start with it. The label can say
// anything, so the user has to see where the link really goes.
const hiddenHost = (href: string | undefined, label: any) => {
    try {
        const url = new URL(href || "");
        const labelHost =
            typeof label == "string" &&
            label
                .replace(/^https?:\/\//i, "")
                .split(/[/?#]/)[0]
                .toLowerCase();
        return isInternal(url) || labelHost == url.host ? null : url.host;
    } catch (_) {
        return null;
    }
};

const linkRenderer =
    (preview?: boolean) =>
    ({ node, children, ...props }: any) => {
        // Such links go to other hosts too.
        if (props.href?.startsWith("//")) props.href = "https:" + props.href;
        let className = null;
        let label: string = children;
        let child: string = children;
        let host = hiddenHost(props.href, label);
        if (typeof child == "string") {
            // YouTube
            let matches = child.match(
                /https:\/\/(www\.)?(youtu.be\/|youtube.com\/watch\?v=)([a-zA-Z0-9\-_]+)/,
            );
            if (matches) {
                const id = matches.pop();
                return id ? <YouTube id={id} preview={preview} /> : null;
            }

            // Twitter/X - only check child text (like YouTube) to respect markdown link labels
            const tweetId = extractTweetId(child);
            if (tweetId) {
                return <Tweet tweetId={tweetId} preview={preview} />;
            }

            matches = isALink(child) || isALink(props.href);
            if (matches) {
                try {
                    const url = new URL(props.href);

                    // Internal links
                    if (isInternal(url)) {
                        const nonMarkdownLink = label == url.href;
                        let link = url.href.replace(url.origin + "/", "");
                        props.href = (link.startsWith("#") ? "" : "#/") + link;
                        if (nonMarkdownLink)
                            label = props.href.replace("#", "");
                    } else if (child == props.href.replace(/&amp;/g, "&")) {
                        className = "external";
                        label = url.hostname.toUpperCase();
                        props.rel = "nofollow noopener noreferrer";
                        props.target = "_blank";
                    }
                } catch (e) {}
            }
            // local link
            else if (props.href.startsWith("/")) {
                props.href = "#" + props.href.replace("/#/", "/");
            }
        }
        return (
            <a className={className} {...props}>
                {label}
                {/* The label can contain characters that change the direction of the text. */}
                {host && <small dir="ltr"> [{host}]</small>}
            </a>
        );
    };

// Shows an image as a link, so that it's not loaded.
const imageLink =
    (preview?: boolean) =>
    ({ src, alt }: any) =>
        linkRenderer(preview)({ href: src || "", children: alt || "image" });

// A picture from another server is loaded only after a click: its server sees the IP address of
// everybody who loads it.
const OutsideImage = ({ src, alt }: any) => {
    const [open, setOpen] = React.useState(false);
    let url;
    try {
        url = new URL(src, location.href);
    } catch (_) {
        return null;
    }
    if (!src) return null;
    if (open || url.origin == location.origin)
        return <img src={src} alt={alt} />;
    return (
        <span
            data-meta="skipClicks"
            className="outside_image"
            onClick={(event) => {
                // Inside of a poll option, the click would select the option too.
                event.preventDefault();
                setOpen(true);
            }}
        >
            LOAD PICTURE <small dir="ltr">[{url.host}]</small>
        </span>
    );
};

const markdownizer = (
    value: string,
    urls: { [id: string]: string },
    images: string[],
    blogTitle?: BlogTitle,
    preview?: boolean,
    className?: string,
    linksOnly?: boolean,
) => {
    // There are more ways to write an image in markdown than the backend knows. Nobody has paid for
    // those, so they are displayed as links.
    const isShown = (src: string) =>
        src.startsWith("/blob/") || images.includes(normalizeUrl(src));
    const isPic = (c: any) =>
        c.type && c.type.name == "img" && isShown(c.props.src || "");
    return !value ? null : (
        <div className={`selectable ${className}`}>
            <ReactMarkdown
                children={value}
                remarkPlugins={[remarkGfm]}
                components={{
                    h1: ({ node, children, ...props }) => {
                        if (!blogTitle) return <h1 {...props}>{children}</h1>;
                        let { author, created, length, realm } = blogTitle;
                        return (
                            <>
                                <h1>{children}</h1>
                                <p className="blog_title medium_text vertically_spaced">
                                    By{" "}
                                    <a href={`#/journal/${author}`}>{author}</a>
                                    &nbsp;&nbsp;&middot;&nbsp;&nbsp;
                                    <b>{timeAgo(created, true, "long")}</b>
                                    {realm && (
                                        <>
                                            &nbsp;&nbsp;&middot;&nbsp;&nbsp;
                                            <RealmSpan
                                                name={realm}
                                                classNameArg="realm_tag"
                                                styleArg={{
                                                    borderRadius: "5px",
                                                }}
                                            />
                                        </>
                                    )}
                                    &nbsp;&nbsp;&middot;&nbsp;&nbsp;
                                    {Math.ceil(length / 400)} minutes read
                                </p>
                            </>
                        );
                    },
                    a: linkRenderer(preview || linksOnly),
                    p: ({ node, children, ...props }) => {
                        if (Array.isArray(children)) {
                            const pics = children.filter(isPic).length;
                            if (pics >= 1 && isPic(children[0]))
                                return (
                                    <Gallery
                                        children={children}
                                        isPic={isPic}
                                    />
                                );
                            else
                                return (
                                    <>
                                        {splitParagraphsAndPics(
                                            children,
                                            isPic,
                                        )}
                                    </>
                                );
                        } else if (isPic(children))
                            return (
                                <Gallery children={[children]} isPic={isPic} />
                            );
                        return <p {...props}>{children}</p>;
                    },
                    img: ({ node, ...props }: any) => {
                        if (!isShown(props.src || ""))
                            return linksOnly ? (
                                <OutsideImage src={props.src} alt={props.alt} />
                            ) : (
                                imageLink(preview)(props)
                            );
                        let srcUrl;
                        let id: string = props.src;
                        let internal = false;
                        if (props.src.startsWith("/blob/")) {
                            internal = true;
                            id = props.src.replace("/blob/", "");
                            if (id in urls) {
                                props.src = urls[id];
                            } else {
                                setDimensions(props);
                                props.src = fillerImg;
                            }
                        } else {
                            try {
                                srcUrl = new URL(props.src);
                            } catch (_) {
                                return null;
                            }
                        }
                        const element = (
                            <img
                                {...props}
                                onClick={() =>
                                    previewImg(
                                        props.src,
                                        id,
                                        props.gallery,
                                        urls,
                                    )
                                }
                            />
                        );
                        return internal || props.thumbnail == "true" ? (
                            element
                        ) : (
                            <div className="text_centered">
                                {element}
                                <span className="external_image_bar">
                                    URL:{" "}
                                    <a
                                        rel="nofollow noopener noreferrer"
                                        href={props.src}
                                    >
                                        {srcUrl?.host}
                                    </a>
                                </span>
                            </div>
                        );
                    },
                }}
            />
        </div>
    );
};

const Gallery = ({ children, isPic }: any) => {
    let pictures = children.filter(isPic);
    const urls = pictures.map((pic: any) =>
        pic.props.src.replace("/blob/", ""),
    );
    const nonPictures = children.filter((c: any) => !isPic(c));
    return (
        <>
            <div className="gallery">
                {React.cloneElement(pictures[0], { gallery: urls })}
            </div>
            {pictures.length > 1 && (
                <div
                    data-meta="skipClicks"
                    className="thumbnails row_container"
                >
                    {pictures.map((picture: JSX.Element) =>
                        React.cloneElement(picture, {
                            thumbnail: "true",
                            gallery: urls,
                        }),
                    )}
                </div>
            )}
            {nonPictures.length > 0 && <p>{nonPictures}</p>}
        </>
    );
};

const YouTube = ({ id, preview }: { id: string; preview?: boolean }) => {
    const [open, setOpen] = React.useState(!preview);
    if (open)
        return (
            <span className="video-container" style={{ display: "block" }}>
                <iframe
                    loading="lazy"
                    allowFullScreen={true}
                    referrerPolicy="origin"
                    frameBorder="0"
                    src={`https://youtube.com/embed/${id}`}
                ></iframe>
            </span>
        );
    return (
        <span
            data-meta="skipClicks"
            className="yt_preview"
            onClick={() => setOpen(true)}
        >
            YouTube
        </span>
    );
};

const darkTheme = () => {
    const settings = window.user?.settings;
    if (!settings?.theme) return true;
    if (settings.theme == "custom") return settings.x_embed_theme != "light";
    return [
        "black",
        "dark",
        "calm",
        "classic",
        "midnight",
        "dracula",
        "abyss",
    ].includes(settings.theme);
};

const TWITTER_ORIGIN = "https://platform.twitter.com";
const TWEET_LOADING_TIMEOUT_MS = 10000;

// The tweet is displayed by a page of Twitter inside of a sandboxed frame. We never run their code
// on our page: it would have access to everything the signed-in user can do.
const Tweet = ({
    tweetId,
    preview,
}: {
    tweetId: string;
    preview?: boolean;
}) => {
    const frame = React.useRef<HTMLIFrameElement>(null);
    const [open, setOpen] = React.useState(!preview);
    const [height, setHeight] = React.useState(200);
    const [loaded, setLoaded] = React.useState(false);
    const [responded, setResponded] = React.useState(false);
    const [unavailable, setUnavailable] = React.useState(false);

    React.useEffect(() => {
        const onMessage = ({ origin, source, data }: MessageEvent) => {
            if (
                origin != TWITTER_ORIGIN ||
                !frame.current ||
                source != frame.current.contentWindow
            )
                return;
            const { method, params } = data?.["twttr.embed"] || {};
            setResponded(true);
            if (method == "twttr.private.no_results") setUnavailable(true);
            if (method == "twttr.private.resize") {
                const height = Number(params?.[0]?.height);
                if (height > 0) setHeight(Math.min(height, 5000));
            }
        };
        window.addEventListener("message", onMessage);
        return () => window.removeEventListener("message", onMessage);
    }, []);

    // Some browsers and extensions block everything from Twitter.
    React.useEffect(() => {
        if (!loaded || responded) return;
        const timer = setTimeout(
            () => setUnavailable(true),
            TWEET_LOADING_TIMEOUT_MS,
        );
        return () => clearTimeout(timer);
    }, [loaded, responded]);

    if (!open)
        return (
            <span
                data-meta="skipClicks"
                className="tweet-preview"
                onClick={() => setOpen(true)}
            >
                Load Tweet
            </span>
        );

    if (unavailable)
        return (
            <span className="tweet-embed tweet-error">
                <a
                    rel="nofollow noopener noreferrer"
                    target="_blank"
                    href={`https://x.com/i/status/${tweetId}`}
                >
                    Tweet unavailable
                </a>
            </span>
        );

    return (
        <span className="tweet-embed">
            <iframe
                ref={frame}
                title="Tweet"
                loading="lazy"
                sandbox="allow-scripts allow-same-origin allow-popups allow-popups-to-escape-sandbox"
                frameBorder="0"
                style={{ height }}
                src={`${TWITTER_ORIGIN}/embed/Tweet.html?id=${tweetId}&theme=${
                    darkTheme() ? "dark" : "light"
                }&conversation=none&dnt=true`}
                onLoad={() => setLoaded(true)}
            ></iframe>
        </span>
    );
};

const setDimensions = (props: any) => {
    const maxHeight = Math.ceil(window.innerHeight / 3);
    const [width, height] = (props.alt.match(/\d+x\d+/) || [
        `${window.innerWidth}x${maxHeight}`,
    ])[0].split("x");
    props.width = parseInt(width);
    props.height = Math.min(maxHeight, parseInt(height));
};

const fillerImg =
    "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAQAAAADCAQAAAAe/WZNAAAAEElEQVR42mNkMGYAA0YMBgAJ4QCdD/t7zAAAAABJRU5ErkJggg==";
