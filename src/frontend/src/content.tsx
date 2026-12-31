import * as React from "react";
import ReactMarkdown from "react-markdown";
import {
    ArrowDown,
    ErrorBoundary,
    externalImages,
    RealmSpan,
    timeAgo,
} from "./common";
import remarkGfm from "remark-gfm";
import { BlogTitle } from "./types";
import { previewImg } from "./image_preview";
import { newYearColors } from "./theme";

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

// Splits a text into links, images and code (odd positions) and the text between them (even
// positions), reading it once from left to right.
const splitLinksAndCode = (text: string) => {
    const parts = [];
    let last = 0;
    let noLink = false;
    let noBlock = false;
    let noCode = false;
    for (let i = 0; i < text.length; i++) {
        const char = text[i];
        let end = -1;
        if (char == "[" || (char == "!" && text[i + 1] == "[")) {
            if (noLink) continue;
            const middle = text.indexOf("](", char == "[" ? i + 1 : i + 2);
            const close = middle < 0 ? -1 : text.indexOf(")", middle + 2);
            if (close < 0) {
                noLink = true;
                continue;
            }
            end = close + 1;
        } else if (char == "`") {
            if (!noBlock && text.startsWith("```", i)) {
                const close = text.indexOf("```", i + 4);
                if (close < 0) noBlock = true;
                else end = close + 3;
            }
            if (end < 0) {
                if (noCode) continue;
                const close = text.indexOf("`", i + 2);
                if (close < 0) {
                    noCode = true;
                    continue;
                }
                end = close + 1;
            }
        } else continue;
        parts.push(text.slice(last, i), text.slice(i, end));
        last = end;
        i = end - 1;
    }
    parts.push(text.slice(last));
    return parts;
};

const linkTagsAndUsers = (mdString: string) =>
    splitLinksAndCode(mdString)
        .map((part, i) => (i % 2 ? part : linkTagsAndUsersPart(part)))
        .join("");

// The characters markdown and links are written with.
const MARKUP = "[]()*_`>#+|~<&\\!-@$/:";
const WORD = /[-.\w+]/;
const PUNCTUATION = "!\"&'),.:;<>?]}*_~";
const LETTER_OR_DIGIT = /[\p{Letter}\p{Number}]/u;
// Texts with more markup than this are shown as written.
const MAX_MARKUP_CHARACTERS = 2000;
const MAX_LIST_AND_QUOTE_MARKS = 500;
const MAX_NESTING = 20;
const MAX_LINE_BREAKS = 1000;
const MAX_WORD_LENGTH = 1000;
const MAX_PUNCTUATION_LENGTH = 200;
// The same for one paragraph: brackets and tags without their other half, marks that start
// emphasis, and the length of the text of a link.
const MAX_UNPAIRED = 20;
const MAX_EMPHASIS_MARKS = 150;
const MAX_LINK_TEXT_LENGTH = 1000;

// Tells if a text is shown as written instead of as markdown.
const plainTextOnly = (text: string) => {
    let markup = 0;
    let marks = 0;
    let lineBreaks = 0;
    let wordLength = 0;
    // Punctuation in a row, with character references like &amp; in it.
    let punctuation = 0;
    let reference = false;
    let unclosedTags = 0;
    // Square brackets of the paragraph that are still open, and closing ones without an opening one.
    let open = 0;
    let unopened = 0;
    // Where the link text that is still open starts, the brackets open in it, and if it can end.
    let linkStart = -1;
    let linkDepth = 0;
    let linkEnds = true;
    // The marks of the paragraph that can start emphasis.
    let emphasis = 0;
    // The list and quote marks the line starts with, and the mark of a separator line ("- - -").
    let marksInLine = 0;
    let separator = "";
    let lineStart = true;
    let emptyLine = true;
    const ends = (char: string) =>
        char == " " || char == "\t" || char == "\n" || char == undefined;
    for (let i = 0; i <= text.length; i++) {
        const char = text[i];
        wordLength = WORD.test(char) ? wordLength + 1 : 0;
        reference = char == "&" || (reference && /[a-z]/i.test(char || " "));
        punctuation =
            reference || PUNCTUATION.includes(char || " ")
                ? punctuation + 1
                : 0;
        if (punctuation > MAX_PUNCTUATION_LENGTH) return true;
        if (char == "\n" || char == undefined) {
            // A line of nothing but the same three or more marks is a separator, not a list.
            if (!separator || marksInLine < 3) {
                marks += marksInLine;
                if (
                    marksInLine > MAX_NESTING ||
                    marks > MAX_LIST_AND_QUOTE_MARKS
                )
                    return true;
            }
            if (++lineBreaks > MAX_LINE_BREAKS + 1) return true;
            // An empty line ends the paragraph.
            if (emptyLine) {
                open = unopened = emphasis = 0;
                linkStart = -1;
            }
            lineStart = true;
            emptyLine = true;
            marksInLine = 0;
            separator = "";
            continue;
        }
        if (linkStart >= 0 && i - linkStart > MAX_LINK_TEXT_LENGTH) return true;
        if (char == " " || char == "\t") continue;
        emptyLine = false;
        if (wordLength > MAX_WORD_LENGTH) return true;
        // Web addresses without "http" count as markup too.
        const counted =
            MARKUP.includes(char) ||
            (char == "." && text.slice(i - 3, i).toLowerCase() == "www");
        if (counted && ++markup > MAX_MARKUP_CHARACTERS) return true;
        if (char == "[") {
            if (++open > MAX_NESTING) return true;
            if (linkStart < 0) {
                linkStart = i;
                linkDepth = 0;
                linkEnds = true;
            }
            linkDepth++;
        } else if (char == "]") {
            if (open > 0) open--;
            else if (++unopened > MAX_UNPAIRED) return true;
            // A link text with code, a tag or another link in it is taken to go on.
            if (linkDepth > 1 && text[i + 1] == "(") linkEnds = false;
            if (linkEnds && text[i - 1] != "\\" && --linkDepth == 0)
                linkStart = -1;
        } else if (char == "`") linkEnds = false;
        else if (char == "<") {
            linkEnds = false;
            const next = text[i + 1];
            if ((next == "!" || next == "?") && ++unclosedTags > MAX_UNPAIRED)
                return true;
        } else if (
            (char == "*" || char == "_" || char == "~") &&
            text[i - 1] != char
        ) {
            // Marks start emphasis at the start of a word.
            let j = i + 1;
            while (text[j] == char) j++;
            if (!LETTER_OR_DIGIT.test(text[i - 1] || " ") && !ends(text[j])) {
                emphasis += j - i;
                if (emphasis > MAX_EMPHASIS_MARKS) return true;
            }
        }
        if (!lineStart) continue;
        let mark = char == ">" || ("-+*".includes(char) && ends(text[i + 1]));
        if (!mark && char >= "0" && char <= "9") {
            let j = i + 1;
            while (text[j] >= "0" && text[j] <= "9") j++;
            mark = (text[j] == "." || text[j] == ")") && ends(text[j + 1]);
            if (mark) {
                i = j;
                if (++markup > MAX_MARKUP_CHARACTERS) return true;
            }
        }
        if (mark) {
            const sameMark = marksInLine == 0 || separator == char;
            separator = (char == "-" || char == "*") && sameMark ? char : "";
            marksInLine++;
        } else {
            lineStart = false;
            separator = "";
        }
    }
    return false;
};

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

const MarkdownContent = ({
    post,
    blogTitle,
    value = "",
    urls,
    collapse,
    preview,
    linksOnly,
    classNameArg,
}: {
    post?: boolean;
    blogTitle?: BlogTitle;
    value: string;
    urls?: { [id: string]: string };
    collapse?: boolean;
    preview?: boolean;
    // For texts shown to people who didn't ask for them: nothing is loaded from other servers
    // without a click, so nobody can use them to find out IP addresses. Everywhere else pictures
    // of other servers are shown by themselves, like in posts.
    linksOnly?: boolean;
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
                            ...(linksOnly && { img: OutsideImage }),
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
    const className = classNameArg || "";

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

// A text as it was written.
const PlainText = ({
    value,
    collapse,
    classNameArg,
}: {
    value: string;
    collapse?: boolean;
    classNameArg?: string;
}) => {
    const cutPos = value.indexOf(CUT);
    const shortened = collapse && cutPos >= 0;
    return (
        <div
            className={`selectable ${classNameArg || ""}`}
            style={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}
        >
            {shortened ? value.slice(0, cutPos) : value}
            {shortened && <ArrowDown />}
        </div>
    );
};

export const Content = (
    props: React.ComponentProps<typeof MarkdownContent>,
) => {
    const value = props.value || "";
    const plainText = (
        <PlainText
            value={value}
            collapse={props.collapse}
            classNameArg={props.classNameArg}
        />
    );
    if (plainTextOnly(value)) return plainText;
    // A text that can't be displayed as markdown is shown as written.
    return (
        <ErrorBoundary fallback={plainText} resetKey={value}>
            <MarkdownContent {...props} />
        </ErrorBoundary>
    );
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
        // Another site opens beside the app, whatever the link is called.
        if (!props.target) {
            try {
                const url = new URL(props.href);
                if (
                    ["http:", "https:"].includes(url.protocol) &&
                    !isInternal(url)
                ) {
                    props.rel = "nofollow noopener noreferrer";
                    props.target = "_blank";
                }
            } catch (_) {}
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
                                onError={
                                    internal
                                        ? (event) =>
                                              loadAgain(event.currentTarget)
                                        : undefined
                                }
                                onClick={(event) =>
                                    previewImg(
                                        // A picture that was asked for again is shown
                                        // from the address that answered.
                                        internal
                                            ? event.currentTarget.src
                                            : props.src,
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
                                        target="_blank"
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
    if (newYearColors()) return true;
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

// A picture that is read a moment too early comes back empty, and the browser would keep that
// answer. It is asked for again, at most twice, under an address the browser hasn't seen yet.
const loadAgain = (picture: HTMLImageElement) => {
    const tries = Number(picture.dataset.tries || 0);
    if (tries >= 2 || !picture.src.includes("/image?offset=")) return;
    picture.dataset.tries = String(tries + 1);
    setTimeout(
        () => {
            picture.src = `${picture.src.replace(/&again=\d+$/, "")}&again=${
                tries + 1
            }`;
        },
        2000 * (tries + 1),
    );
};

const setDimensions = (props: any) => {
    const maxHeight = Math.ceil(window.innerHeight / 3);
    // The size, like 800x600, starts where a number starts.
    const [width, height] = (props.alt.match(/(?<!\d)\d+x\d+/) || [
        `${window.innerWidth}x${maxHeight}`,
    ])[0].split("x");
    props.width = parseInt(width);
    props.height = Math.min(maxHeight, parseInt(height));
};

const fillerImg =
    "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAQAAAADCAQAAAAe/WZNAAAAEElEQVR42mNkMGYAA0YMBgAJ4QCdD/t7zAAAAABJRU5ErkJggg==";
