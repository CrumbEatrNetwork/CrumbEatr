import * as React from "react";
import { Content } from "./content";
import {
    bigScreen,
    blobToUrl,
    ButtonWithLoading,
    externalImages,
    getTokens,
    Loading,
    IconToggleButton,
    paidImages,
} from "./common";
import {
    Bars,
    Code,
    Credits,
    Pic,
    Link,
    List,
    ListNumbered,
    Paperclip,
    Quote,
    Table,
} from "./icons";
import { PostView } from "./post";
import { Extension, Poll as PollType, PostId } from "./types";
import { PollView } from "./poll";
import { showError, showNote } from "./notice";
import { buyCredits } from "./forms";
import { ownAddresses } from "./wallet";
import { withoutHiddenData } from "./hidden_data";

const MAX_IMG_SIZE = 16777216;
const MAX_SUGGESTED_TAGS = 5;

export const Form = ({
    postId,
    comment,
    realmArg,
    expanded,
    submitCallback,
    writingCallback = () => {},
    repost,
    urls,
    content,
    edited,
}: {
    postId?: PostId;
    comment?: boolean;
    realmArg?: string;
    expanded?: boolean;
    submitCallback: (
        value: string,
        blobs: [string, Uint8Array][],
        extension: Extension | undefined,
        realm: string | undefined,
    ) => Promise<boolean>;
    writingCallback?: (arg: string) => void;
    repost?: PostId;
    urls?: { [id: string]: string };
    content?: string;
    // What the form has to know about a post it edits.
    edited?: { poll: boolean; comment: boolean };
}) => {
    const isRepost = repost != null && !isNaN(repost);
    // A repost has no number yet, like a new post. It keeps a draft of its own, or each of the two
    // would open with the unsent text of the other.
    const draftKey = isRepost
        ? `draft_for_repost_${repost}`
        : `draft_for_${comment ? "comment" : "post"}_${postId}`;
    const [value, setValue] = React.useState("");
    const [realm, setRealm] = React.useState(realmArg);
    const [submitting, setSubmitting] = React.useState(false);
    // Drawn again after a purchase, which changes what the member can afford.
    const [, setBought] = React.useState(0);
    const [lines, setLines] = React.useState(3);
    const [totalCosts, setTotalCosts] = React.useState(0);
    const [dragAndDropping, setDragAndDropping] = React.useState(false);
    const [tmpBlobs, setTmpBlobs] = React.useState<{
        [name: string]: Uint8Array;
    }>({});
    const [tmpUrls, setTmpUrls] = React.useState<{
        [name: string]: string;
    }>({});
    const [busy, setBusy] = React.useState(false);
    const [poll, setPoll] = React.useState<PollType>();
    const [showTextField, setShowTextField] = React.useState(
        !!localStorage.getItem(draftKey) || expanded,
    );
    const [suggestedTags, setSuggestedTags] = React.useState<string[]>([]);
    const [suggestedUsers, setSuggestedUsers] = React.useState<string[]>([]);
    const [suggestedRealms, setSuggestedRealms] = React.useState<string[]>([]);
    // The waiting save of the draft.
    const draftTimer = React.useRef<any>(null);
    const [cursor, setCursor] = React.useState(0);
    const textarea = React.useRef<HTMLTextAreaElement>();
    const form = React.useRef();
    // Every form has a picker of its own. Pages opened earlier stay in the document, and with one
    // name for all of them the paperclip would open the picker of the first form there.
    const pickerId = React.useId();
    // The newest text, for work that takes a while: writing goes on meanwhile.
    const newestValue = React.useRef(value);
    newestValue.current = value;
    const tags = window.backendCache.recent_tags;
    const users = Object.values(window.backendCache.users);
    const realms = Object.keys(window.backendCache.realms_data);
    const { max_post_length, max_blob_size_bytes } = window.backendCache.config;

    const previewAtLeft = bigScreen() && !comment;

    const handleSubmit = async () => {
        if (value.length == 0 || value.length > max_post_length) {
            showNote(
                `Post length should be larger than 0 and shorter than ${max_post_length} characters.`,
            );
            return false;
        }
        setSubmitting(true);

        // Note that `tmpUrls` contains ids and urls for both existing and new
        // blobs. Find which ids are actually referenced in the text and then
        // collect their blobs in `blobArrays`.
        const blobIds = Object.keys(tmpUrls).filter((id) =>
            value.includes(`(/blob/${id})`),
        );
        const blobArrays = [] as [string, Uint8Array][];
        for (const id of blobIds) {
            if (tmpBlobs[id]) {
                blobArrays.push([id, tmpBlobs[id]]);
            }
        }

        // Every picture in the text has to be attached. The same one can stand there twice.
        const pictures = /!\[.*?\]\(\/blob\/(.*?)\)/g;
        let unattached = false;
        for (
            let found = pictures.exec(value);
            found;
            found = pictures.exec(value)
        )
            if (!Object.prototype.hasOwnProperty.call(tmpUrls, found[1]))
                unattached = true;
        if (unattached) {
            showNote(
                "You're referencing pictures that are not attached anymore. Please re-upload.",
            );
            setSubmitting(false);
            return false;
        } else {
            let extension;
            if (poll) {
                // Trim
                poll.options = poll.options
                    .map((option: string) => option.trim())
                    .filter((option: string) => !!option);
                extension = { Poll: poll };
            } else if (repost != undefined) {
                extension = { Repost: repost };
            }
            let result;
            try {
                result = await submitCallback(
                    value,
                    blobArrays,
                    extension,
                    realm,
                );
            } catch (error) {
                // Without this the form would stay locked while its button works again, and a
                // second tap could send the same text once more.
                console.error(error);
                showError(
                    "Something went wrong while sending. Please check whether your post is there before you try again.",
                );
                setSubmitting(false);
                return false;
            }
            if (result) {
                setValue("");
                clearTimeout(draftTimer.current);
                localStorage.removeItem(draftKey);
                setLines(3);
                setShowTextField(false);
            }
        }
        setSubmitting(false);
        return true;
    };

    const dragOverHandler = (ev: any) => {
        setDragAndDropping(true);
        ev.preventDefault();
    };

    const dropHandler = async (ev: any) => {
        ev.preventDefault();
        const files = (ev.dataTransfer || ev.target).files;
        // Words dragged over the form, for example: there is nothing to attach.
        if (!files || files.length == 0) {
            setDragAndDropping(false);
            return;
        }
        setBusy(true);
        try {
            await addPictures(files);
        } catch (error) {
            // A file that can't be read at all has its own message already.
            if (error) showError("This file can't be read as a picture.");
        }
        setDragAndDropping(false);
        setBusy(false);
    };

    const addPictures = async (files: FileList) => {
        const fileLinks = [];
        for (let i = 0; i < files.length; i++) {
            let file = files[i];
            let content = await loadFile(file);
            // A small file would go out as it is, with all that a camera writes into a photo
            // besides the picture: the place, the time, the device. They are taken out first.
            // A large one is drawn anew below, which leaves them behind as well.
            if (content.byteLength <= max_blob_size_bytes)
                content = await withoutHiddenData(
                    content,
                    iOS() ? MAX_IMG_SIZE : Infinity,
                );
            let image = await loadImage(content);
            // An iPhone can't draw more than 16 megapixels, and its photos can have more. Such a
            // photo is never drawn larger than that.
            const pixels = image.height * image.width;
            const largest =
                iOS() && pixels > MAX_IMG_SIZE
                    ? Math.floor(100 * Math.sqrt(MAX_IMG_SIZE / pixels))
                    : 100;
            let resized_content = content,
                low = 0,
                high = largest;
            if (content.byteLength > max_blob_size_bytes)
                while (true) {
                    const scale = (low + high) / 2;
                    resized_content = await resize(content, scale / 100);
                    const ratio =
                        resized_content.byteLength / max_blob_size_bytes;
                    if (ratio < 1 && (0.92 < ratio || high - low < 1)) {
                        break;
                    } else if (ratio > 1) {
                        content = resized_content;
                        high = 100;
                    } else {
                        low = scale;
                    }
                }
            const size = Math.ceil(resized_content.byteLength / 1024);
            const resized_content_bytes = new Uint8Array(resized_content);
            let key = await hash(resized_content);
            tmpBlobs[key] = resized_content_bytes;
            setTmpBlobs(tmpBlobs);
            tmpUrls[key] = blobToUrl(resized_content);
            setTmpUrls(tmpUrls);
            image = await loadImage(resized_content);
            fileLinks.push(
                `![${image.width}x${image.height}, ${size}kb](/blob/${key})`,
            );
            setDragAndDropping(false);
        }
        // Preparing a picture takes a while, and the field stays open. The pictures go into the
        // text as it is now, at the place where the caret is now.
        const field = textarea.current;
        const text = field ? field.value : newestValue.current;
        const caret = Math.min(field?.selectionStart ?? cursor, text.length);
        const result = insertNewPicture(text, caret, fileLinks);
        setValue(result.newValue);
        // A save of the older text may still be waiting.
        clearTimeout(draftTimer.current);
        localStorage.setItem(draftKey, result.newValue);
        setFocus();
        setCursor(result.newCursor);
        setTimeout(
            () =>
                textarea.current?.setSelectionRange(
                    result.newCursor,
                    result.newCursor,
                ),
            0,
        );
    };

    const onValueChange = (value: string) => {
        setValue(value);
        clearTimeout(draftTimer.current);
        const cursor = (textarea.current?.selectionStart || 0) - 1;
        const suggestedTags = suggestTokens(cursor, value, tags, "#");
        setSuggestedTags(suggestedTags);
        const suggestedUsers = suggestTokens(cursor, value, users, "@");
        setSuggestedUsers(suggestedUsers);
        const suggestedRealms = suggestTokens(cursor, value, realms, "/");
        setSuggestedRealms(suggestedRealms);
        draftTimer.current = setTimeout(
            () => localStorage.setItem(draftKey, value),
            1500,
        );
        if (writingCallback) writingCallback(value);
    };

    const maybeInsertSuggestion = (event: any) => {
        let pos = textarea.current?.selectionStart || 0;
        setCursor(pos);
        if (event.charCode == 13) {
            const cursor = pos - 1;
            const suggestedTags = suggestTokens(cursor, value, tags, "#");
            const suggestedUsers = suggestTokens(cursor, value, users, "@");
            const suggestedRealms = suggestTokens(cursor, value, realms, "/");
            if (suggestedTags.length) {
                insertSuggestion(event, "#", suggestedTags[0]);
            } else if (suggestedUsers.length) {
                insertSuggestion(event, "@", suggestedUsers[0]);
            } else if (suggestedRealms.length) {
                insertSuggestion(event, "/", suggestedRealms[0]);
            }
        }
    };

    const insertSuggestion = (event: any, trigger: string, token: string) => {
        event.preventDefault();
        setSuggestedTags([]);
        setSuggestedUsers([]);
        setSuggestedRealms([]);
        const cursor = textarea.current?.selectionStart || 0;
        // The start of the word the caret is in, found the way the suggestions are. They were
        // made for the place the caret had then, and don't fit another one.
        let i = cursor - 1;
        while (i >= 0 && value[i].match(/(\p{L}|-|\d)/gu)) i--;
        const typed = value.slice(i + 1, cursor).toLowerCase();
        if (value[i] != trigger || !token.toLowerCase().startsWith(typed))
            return;
        // The word is completed where it stands, and writing goes on behind it.
        const rest = value.slice(cursor);
        const gap = rest.match(/^\s/) ? "" : " ";
        setValue(value.slice(0, i + 1) + token + gap + rest);
        setFocus();
        const position = i + 1 + token.length + 1;
        setCursor(position);
        setTimeout(
            () => textarea.current?.setSelectionRange(position, position),
            0,
        );
    };

    const setFocus = () => {
        if (textarea.current && !content) textarea.current.focus();
    };

    const id = `form_${postId}_${lines}`;

    React.useEffect(() => {
        clearTimeout(timer);
        timer = setTimeout(async () => {
            // Images which are a part of the edited post already, are free.
            const newBlobs = Object.keys(tmpBlobs).filter(
                (id) =>
                    !(urls && id in urls) && value.includes(`(/blob/${id})`),
            );
            const oldImages = externalImages(content || "");
            const newImages = externalImages(value).filter(
                (url) => !oldImages.includes(url),
            );
            setTotalCosts(
                (await costs(
                    value,
                    newBlobs.length,
                    paidImages(newImages).length,
                    // An edit of a poll is charged for the poll again.
                    !!poll || !!edited?.poll,
                )) || totalCosts,
            );
        }, 1000);
    }, [value, poll, edited?.poll]);
    React.useEffect(() => {
        // A copy: new pictures are added to it, and `urls` has to keep telling the old ones apart.
        if (urls) setTmpUrls({ ...urls });
    }, [urls]);
    React.useEffect(() => setRealm(realmArg), [realmArg]);
    React.useEffect(() => {
        const draft = localStorage.getItem(draftKey);
        let effContent = content || draft || "";
        // The page reloads when the login expires, so there can be unsaved changes of an old post.
        if (content && draft && draft != content) {
            if (confirm("Do you want to restore your unsaved changes?"))
                effContent = draft;
            else localStorage.removeItem(draftKey);
        }
        setValue(effContent);
        setLines(effContent.split("\n").length + 2);
    }, [content]);
    React.useEffect(() => setFocus(), [showTextField, focus]);
    const ref = React.useRef();

    // The field grows with its text, one step each time the form is drawn. While it is drawn
    // anew the field in the document still has its old height, so it is only measured when it
    // has the height this drawing knows of.
    const self = textarea.current;
    if (self && self.rows == lines && self.clientHeight < self.scrollHeight)
        setLines(lines + 2);

    let trigger = "",
        completionList = [];
    if (suggestedTags.length) {
        trigger = "#";
        completionList = suggestedTags;
    } else if (suggestedUsers.length) {
        trigger = "@";
        completionList = suggestedUsers;
    } else {
        trigger = "/";
        completionList = suggestedRealms;
    }

    const showPreview = value || isRepost;

    const preview = (
        <article
            ref={ref as unknown as any}
            className={`bottom_spaced max_width_col ${
                postId == null ? "prime" : ""
            } framed`}
        >
            <Content post={true} urls={tmpUrls} value={value} preview={true} />
            {poll && (
                <PollView poll={poll} created={Number(new Date()) * 1000000} />
            )}
            {isRepost &&
                React.useMemo(
                    () => (
                        <PostView
                            id={repost}
                            repost={true}
                            classNameArg="repost"
                        />
                    ),
                    [repost],
                )}
        </article>
    );

    const formButton = (
        title: string,
        content: JSX.Element,
        map: (arg: string) => string,
    ) => (
        <button
            className="max_width_col"
            title={title}
            onClick={(e) => {
                e.preventDefault();
                const element: any = textarea.current;
                const start = element.selectionStart;
                const end = element.selectionEnd;
                const selection = element.value.substring(start, end);
                setValue(
                    value.slice(0, start) + map(selection) + value.slice(end),
                );
                element.focus();
            }}
        >
            {content}
        </button>
    );
    const user = window.user;
    const tooExpensive = user.cycles < totalCosts;

    return (
        <div
            onDrop={dropHandler}
            onDragOver={dragOverHandler}
            className="column_container"
        >
            {tooExpensive && (
                <div className="banner vertically_spaced">
                    You are low on credits! Please{" "}
                    <a
                        href="#"
                        data-testid="low-credits-buy"
                        onClick={async (event) => {
                            event.preventDefault();
                            const own = ownAddresses(window.user);
                            if (!own) {
                                showError(
                                    "Your wallet couldn't be opened safely. Please reload the page.",
                                );
                                return;
                            }
                            if (await buyCredits(own)) {
                                await window.reloadUser();
                                setBought((count) => count + 1);
                            }
                        }}
                    >
                        mint credits
                    </a>{" "}
                    to create this post.
                </div>
            )}
            {!showTextField && (
                <input
                    type="text"
                    className="text_field"
                    placeholder="Reply here..."
                    onFocus={() => setShowTextField(true)}
                />
            )}
            {showTextField && (
                <form
                    ref={form as unknown as any}
                    className={`${
                        submitting ? "inactive" : ""
                    } column_container bottom_spaced`}
                >
                    <div className="row_container">
                        {previewAtLeft && showPreview ? preview : null}
                        <div
                            className={`column_container max_width_col ${
                                previewAtLeft && showPreview
                                    ? "left_half_spaced"
                                    : ""
                            }`}
                        >
                            <div className="row_container bottom_half_spaced">
                                {formButton(
                                    "Bold",
                                    <b>B</b>,
                                    (v) => `**${v}**`,
                                )}
                                {formButton(
                                    "Italic",
                                    <i>I</i>,
                                    (v) => `_${v}_`,
                                )}
                                {formButton(
                                    "Strikethrough",
                                    <s>S</s>,
                                    (v) => `~${v}~`,
                                )}
                                {formButton("List", <List />, (v) =>
                                    v
                                        .split("\n")
                                        .map((line) => "- " + line)
                                        .join("\n"),
                                )}
                                {formButton(
                                    "Numbered list",
                                    <ListNumbered />,
                                    (v) =>
                                        v
                                            .split("\n")
                                            .map(
                                                (line, i) =>
                                                    i + 1 + ". " + line,
                                            )
                                            .join("\n"),
                                )}
                                {formButton(
                                    "Quote",
                                    <Quote />,
                                    (v) => `> ${v}`,
                                )}
                                {/* Marked words are never taken away: a question that
                                    is closed leaves them as they are, and what a button
                                    adds by itself goes behind them. */}
                                {formButton("Link", <Link />, (v) => {
                                    const link = prompt("URL:");
                                    if (!link) return v;
                                    return `[${v}](${link})`;
                                })}
                                {formButton(
                                    "Picture by address",
                                    <Pic />,
                                    (v) => {
                                        const alt = prompt("Image name");
                                        if (!alt) return v;
                                        const src = prompt("URL");
                                        if (!src) return v;
                                        return `${v}${v ? " " : ""}![${alt}](${src})`;
                                    },
                                )}
                                {formButton(
                                    "Code",
                                    <Code />,
                                    (v) => `\`${v}\``,
                                )}
                                {formButton(
                                    "Table",
                                    <Table />,
                                    (v) => v + tableTemplate,
                                )}
                            </div>
                            <textarea
                                id={id}
                                ref={textarea as unknown as any}
                                rows={lines}
                                disabled={submitting}
                                value={value}
                                onKeyPress={maybeInsertSuggestion}
                                onKeyUp={() =>
                                    setCursor(
                                        textarea.current?.selectionStart || 0,
                                    )
                                }
                                onFocus={() =>
                                    setCursor(
                                        textarea.current?.selectionStart || 0,
                                    )
                                }
                                className={`max_width_col ${
                                    dragAndDropping ? "active_element" : null
                                }`}
                                onChange={(event) =>
                                    onValueChange(event.target.value)
                                }
                            ></textarea>
                        </div>
                    </div>
                    {busy && (
                        <Loading classNameArg="top_spaced" spaced={false} />
                    )}
                    {!busy && completionList.length > 0 && (
                        <div
                            className="top_spaced "
                            style={{ textAlign: "right" }}
                        >
                            {completionList.map((token, i) => (
                                <button
                                    key={token}
                                    className={`right_spaced bottom_half_spaced ${
                                        i ? "" : "active"
                                    }`}
                                    onClick={(e) =>
                                        insertSuggestion(e, trigger, token)
                                    }
                                >{`${trigger}${token}`}</button>
                            ))}
                        </div>
                    )}
                    {/* The row with the price and SEND stays where it is while
                        suggestions are shown above it. */}
                    {!busy && (
                        <div className="spaced vcentered top_half_spaced">
                            <div className="vcentered max_width_col flex_ended">
                                <div className="max_width_col"></div>
                                <Credits />
                                <code
                                    className="left_half_spaced"
                                    data-testid="credit-cost"
                                >{`${totalCosts}`}</code>
                                <label
                                    htmlFor={pickerId}
                                    className="action left_spaced clickable"
                                    data-testid="file-picker"
                                    title="Attach pictures"
                                >
                                    <Paperclip />
                                </label>
                                <input
                                    id={pickerId}
                                    style={{ display: "none" }}
                                    type="file"
                                    multiple
                                    accept=".png, .jpg, .jpeg, .gif"
                                    onChange={dropHandler}
                                />
                                {postId == null && !isRepost && (
                                    <IconToggleButton
                                        testId="poll-button"
                                        title="Poll"
                                        classNameArg="left_half_spaced"
                                        icon={<Bars />}
                                        pressed={!!poll}
                                        onClick={() => {
                                            // Answering no leaves the poll as it was written.
                                            if (poll) {
                                                if (confirm("Delete the poll?"))
                                                    setPoll(undefined);
                                                return;
                                            }
                                            setPoll({
                                                options: [
                                                    "Option 1",
                                                    "Option 2",
                                                    "...",
                                                ],
                                                votes: {},
                                                voters: [],
                                                deadline: 24,
                                                weighted_by_karma: {},
                                                weighted_by_tokens: {},
                                            });
                                        }}
                                    />
                                )}
                                {/* A comment stays in the realm of its discussion. */}
                                {!comment &&
                                    !edited?.comment &&
                                    user.realms.length > 0 &&
                                    (!realm || user.realms.includes(realm)) && (
                                        <select
                                            value={realm || ""}
                                            className="small_text left_spaced"
                                            onChange={(event) =>
                                                setRealm(event.target.value)
                                            }
                                        >
                                            <option value="">
                                                {window.backendCache.config.name.toUpperCase()}
                                            </option>
                                            {user.realms.map((name) => (
                                                <option key={name} value={name}>
                                                    {name}
                                                </option>
                                            ))}
                                        </select>
                                    )}
                                {!tooExpensive && (
                                    <ButtonWithLoading
                                        classNameArg="active left_spaced"
                                        label="SEND"
                                        onClick={handleSubmit}
                                    />
                                )}
                            </div>
                        </div>
                    )}
                    {poll && (
                        <div className="column_container bottom_spaced">
                            <h2>Poll</h2>
                            VARIANTS (ONE PER LINE, FROM 2 TO 20):
                            <textarea
                                data-testid="poll-editor"
                                rows={poll.options.length + 2}
                                className="bottom_spaced"
                                value={poll.options.join("\n")}
                                onChange={(e) =>
                                    setPoll({
                                        ...poll,
                                        options: e.target.value.split("\n"),
                                    })
                                }
                            ></textarea>
                            EXPIRATION:
                            <select
                                value={poll.deadline}
                                onChange={(e) =>
                                    setPoll({
                                        ...poll,
                                        deadline: parseInt(e.target.value),
                                    })
                                }
                            >
                                {[1, 2, 3, 4, 5, 6, 7].map((d) => (
                                    <option
                                        key={d}
                                        value={`${d * 24}`}
                                    >{`${d} DAY${d == 1 ? "" : "S"}`}</option>
                                ))}
                            </select>
                        </div>
                    )}
                </form>
            )}
            {!previewAtLeft && showPreview && preview}
        </div>
    );
};

const insertNewPicture = (
    value: string,
    cursor: number,
    fileLinks: string[],
) => {
    const preCursorLine = value.slice(0, cursor).split("\n").pop();
    const newLineNeeded = !!preCursorLine && !preCursorLine.startsWith("![");
    const insertion = fileLinks.join("\n");
    const insertionLength = insertion.length;
    return {
        newValue:
            value.slice(0, cursor) +
            (newLineNeeded ? "\n\n" : "") +
            insertion +
            "\n" +
            value.slice(cursor),
        newCursor: cursor + insertionLength + (newLineNeeded ? 3 : 1),
    };
};

let timer: any = null;
let tagCache = "";
let tagCosts: number = 0;

const costs = async (
    value: string,
    blobs: number,
    externalImages: number,
    poll: boolean,
) => {
    const tags = getTokens("#$", value);
    if (tags.toString() != tagCache) {
        const answer = await window.api.query<number>("tags_cost", tags);
        tagCosts = answer ?? 0;
        // Without an answer, the price is asked for again with the next change.
        tagCache = answer == null ? "" : tags.toString();
    }

    const { post_cost, blob_cost, poll_cost, external_image_cost } =
        window.backendCache.config;
    return (
        post_cost +
        tagCosts +
        blobs * blob_cost +
        externalImages * external_image_cost +
        (poll ? poll_cost : 0)
    );
};

export const loadFile = (file: any): Promise<ArrayBuffer> => {
    const reader = new FileReader();
    return new Promise((resolve, reject) => {
        reader.onerror = () => {
            reader.abort();
            showError("Couldn't upload file!");
            reject(undefined);
        };
        reader.onload = () => resolve(reader.result as ArrayBuffer);
        reader.readAsArrayBuffer(file);
    });
};

const loadImage = (blob: ArrayBuffer): Promise<HTMLImageElement> => {
    const image = new Image();
    return new Promise((resolve, reject) => {
        image.onload = () => resolve(image);
        image.onerror = () => reject(new Error("not a picture"));
        image.src = blobToUrl(blob);
    });
};

const canvasToBlob = (canvas: HTMLCanvasElement): Promise<ArrayBuffer> =>
    new Promise((resolve, reject) =>
        canvas.toBlob(
            (blob) =>
                blob
                    ? blob.arrayBuffer().then(resolve, reject)
                    : reject(new Error("the picture couldn't be written")),
            "image/jpeg",
            0.5,
        ),
    );

// Center-crops an uploaded image to a square and re-encodes it as JPEG for use as an avatar.
// The canvas re-encode strips EXIF/metadata and sanitizes the bytes (raster only); the browser
// applies EXIF orientation to the source <img> before we draw, so output is correctly oriented.
export const cropSquareToJpeg = async (
    content: ArrayBuffer,
    size = 256,
    quality = 0.7,
): Promise<Uint8Array> => {
    const img = await loadImage(content);
    const side = Math.min(img.width, img.height);
    const sx = (img.width - side) / 2;
    const sy = (img.height - side) / 2;
    const canvas = document.createElement("canvas");
    canvas.width = size;
    canvas.height = size;
    const ctx = canvas.getContext("2d");
    if (ctx) ctx.drawImage(img, sx, sy, side, side, 0, 0, size, size);
    const buf = await new Promise<ArrayBuffer>((resolve) =>
        canvas.toBlob(
            (blob) => blob && blob.arrayBuffer().then(resolve),
            "image/jpeg",
            quality,
        ),
    );
    return new Uint8Array(buf);
};

const hash = async (buffer: ArrayBuffer): Promise<string> => {
    const result = await crypto.subtle.digest("SHA-256", buffer);
    const hashArray = Array.from(new Uint8Array(result)).slice(0, 4);
    return hashArray
        .map((bytes) => bytes.toString(16).padStart(2, "0"))
        .join("");
};

const resize = async (
    blob: ArrayBuffer,
    scale: number,
): Promise<ArrayBuffer> => {
    const image = await loadImage(blob);
    const canvas = downScaleImage(image, scale);
    return await canvasToBlob(canvas);
};

const suggestTokens = (
    cursor: number,
    value: string,
    tokens: string[],
    trigger: string,
) => {
    let currentTag = "";
    let i;
    for (i = cursor; i >= 0 && value[i].match(/(\p{L}|-|\d)/gu); i--) {
        currentTag = value[i] + currentTag;
    }
    // As on the finished post, a sign in the middle of a word or of a web address starts nothing.
    const wordStart = i <= 0 || /\s|\(/.test(value[i - 1]);
    if (value[i] == trigger && wordStart) {
        const result = tokens
            .filter((tag) => tag.length >= currentTag.length)
            .filter((tag) =>
                tag.toLowerCase().startsWith(currentTag.toLowerCase()),
            );
        result.sort((a, b): number => {
            if (a.length != b.length) {
                return a.length - b.length;
            }
            return a < b ? -1 : 0;
        });
        return result.slice(0, MAX_SUGGESTED_TAGS);
    }
    return [];
};

// scales the image by (float) scale < 1
// returns a canvas containing the scaled image.
function downScaleImage(
    img: HTMLImageElement,
    scale: number,
): HTMLCanvasElement {
    let width = img.width;
    let height = img.height;
    const MAX_WIDTH = width * scale;
    const MAX_HEIGHT = height * scale;
    // Change the resizing logic
    if (width > height) {
        if (width > MAX_WIDTH) {
            height = height * (MAX_WIDTH / width);
            width = MAX_WIDTH;
        }
    } else {
        if (height > MAX_HEIGHT) {
            width = width * (MAX_HEIGHT / height);
            height = MAX_HEIGHT;
        }
    }
    const canvas = document.createElement("canvas");
    canvas.width = width;
    canvas.height = height;
    const ctx = canvas.getContext("2d");
    if (ctx) {
        ctx.drawImage(img, 0, 0, width, height);
    }
    return canvas;
}

const iOS = () =>
    [
        "iPad Simulator",
        "iPhone Simulator",
        "iPod Simulator",
        "iPad",
        "iPhone",
        "iPod",
    ].includes(navigator.platform);

const tableTemplate =
    "\n| XXX | YYY | ZZZ |\n" +
    "|-----|:---:|----:|\n" +
    "|  A  |  B  |  C  |\n" +
    "|  D  |  E  |  F  |\n";
