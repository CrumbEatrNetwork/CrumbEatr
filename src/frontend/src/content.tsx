import * as React from "react";
import ReactMarkdown from "react-markdown";
import { ArrowDown, RealmSpan, timeAgo } from "./common";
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
    primeMode,
    classNameArg,
}: {
    post?: boolean;
    blogTitle?: BlogTitle;
    value: string;
    urls?: { [id: string]: string };
    collapse?: boolean;
    preview?: boolean;
    primeMode?: boolean;
    classNameArg?: string;
}) => {
    value = linkTagsAndUsers(value);

    if (!post)
        return (
            <div className={`selectable ${classNameArg}`}>
                <ReactMarkdown
                    components={
                        {
                            a: linkRenderer(preview),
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

    return React.useMemo(
        () => (
            <>
                {markdownizer(value, urls || {}, blogTitle, preview, className)}
                {shortened &&
                    (collapse ? (
                        <ArrowDown />
                    ) : (
                        markdownizer(extValue, urls || {}, undefined, preview)
                    ))}
            </>
        ),
        [value, extValue, urls, collapse],
    );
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

const linkRenderer =
    (preview?: boolean) =>
    ({ node, children, ...props }: any) => {
        let className = null;
        let label: string = children;
        let child: string = children;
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
                    if (
                        window.backendCache.config.domains.some((domain) =>
                            url.hostname.includes(domain),
                        )
                    ) {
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
                    } else {
                        label = child;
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
            </a>
        );
    };

const markdownizer = (
    value: string,
    urls: { [id: string]: string },
    blogTitle?: BlogTitle,
    preview?: boolean,
    className?: string,
) =>
    !value ? null : (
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
                    a: linkRenderer(preview),
                    p: ({ node, children, ...props }) => {
                        const isPic = (c: any) =>
                            c.type && c.type.name == "img";
                        if (Array.isArray(children)) {
                            const pics = children.filter(isPic).length;
                            if (pics >= 1 && isPic(children[0]))
                                return <Gallery children={children} />;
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
                            return <Gallery children={[children]} />;
                        return <p {...props}>{children}</p>;
                    },
                    img: ({ node, ...props }: any) => {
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

const Gallery = ({ children }: any) => {
    let pictures = children.filter((c: any) => c.type && c.type.name == "img");
    const urls = pictures.map((pic: any) =>
        pic.props.src.replace("/blob/", ""),
    );
    const nonPictures = children.filter(
        (c: any) => !c.type || c.type.name != "img",
    );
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

const Tweet = ({
    tweetId,
    preview,
}: {
    tweetId: string;
    preview?: boolean;
}) => {
    const containerRef = React.useRef<HTMLDivElement>(null);
    const [status, setStatus] = React.useState<
        "idle" | "loading" | "loaded" | "error"
    >(preview ? "idle" : "loading");

    const loadTweet = React.useCallback(() => {
        const container = containerRef.current;
        if (!container) return;

        const twttr = window.twttr;
        if (!twttr) {
            console.warn("Twitter widgets library not loaded");
            setStatus("error");
            return;
        }

        setStatus("loading");
        container.innerHTML = "";

        const userTheme = window.user?.settings?.theme;
        const isDarkTheme =
            userTheme === "custom"
                ? window.user?.settings?.x_embed_theme !== "light"
                : userTheme
                  ? [
                        "black",
                        "dark",
                        "calm",
                        "classic",
                        "midnight",
                        "dracula",
                        "abyss",
                    ].includes(userTheme)
                  : true;

        twttr.widgets
            .createTweet(tweetId, container, {
                conversation: "none",
                theme: isDarkTheme ? "dark" : "light",
            })
            .then((element) => {
                if (element) {
                    setStatus("loaded");
                } else {
                    setStatus("error");
                }
            })
            .catch((err) => {
                console.error("Failed to render tweet:", err);
                setStatus("error");
            });
    }, [tweetId]);

    React.useEffect(() => {
        if (!preview && status === "loading") {
            loadTweet();
        }
    }, [preview, status, loadTweet]);

    React.useEffect(() => {
        return () => {
            const container = containerRef.current;
            if (container) {
                container.innerHTML = "";
            }
        };
    }, []);

    if (status === "error") {
        return <div className="tweet-embed tweet-error">Tweet unavailable</div>;
    }

    if (status === "idle") {
        return (
            <span
                data-meta="skipClicks"
                className="tweet-preview"
                onClick={loadTweet}
            >
                Load Tweet
            </span>
        );
    }

    return (
        <div
            ref={containerRef}
            className="tweet-embed"
            style={{ minHeight: status === "loading" ? "200px" : "auto" }}
        />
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
