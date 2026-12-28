import * as React from "react";
import { Form } from "./form";
import {
    expandUser,
    failed,
    fitsOneMessage,
    getPatch,
    loadPosts,
    currentRealm,
    MAX_POST_SIZE_BYTES,
    NotFound,
} from "./common";
import { Extension, Post, PostId } from "./types";
import {
    filesToUrls,
    NO_ANSWER_YET,
    postMade,
    sendOnce,
    STILL_NO_ANSWER,
} from "./post";
import { wellFormed } from "./patch";
import { showError, showNote } from "./notice";
import { UNCLEAR_RESULT } from "./api";

// The app keeps this many older versions of a post and refuses an edit after that.
const MAX_OLDER_VERSIONS = 10;

// The post as the app has it now; nothing if no answer came.
const readPost = async (id: PostId): Promise<Post | undefined> => {
    const posts = await window.api.query<Post[]>("posts", [id]);
    return posts?.length ? expandUser(posts[0]) : undefined;
};

export const PostSubmissionForm = ({
    id,
    repost,
}: {
    id?: PostId;
    repost?: PostId;
}) => {
    const [post, setPost] = React.useState<Post>();
    const [notFound, setNotFound] = React.useState(false);
    // The last try to save an edit got no answer, so it may have been saved.
    const unansweredEdit = React.useRef(false);

    const load = async () => {
        if (id == undefined) return;
        const post = (await loadPosts([id])).pop();
        if (!post) {
            if (!isNaN(id)) setNotFound(true);
            return;
        }
        setPost(post);
    };

    React.useEffect(() => {
        load();
    }, []);

    const callback = async (
        text: string,
        blobs: [string, Uint8Array][],
        extension: Extension | undefined,
        realm: string | undefined,
    ): Promise<boolean> => {
        let postId;
        text = text.trim();
        const optionalRealm = realm ? [realm] : [];
        if (post?.id != undefined) {
            let current = post;
            // After a try without an answer the post is read anew: the edit may be in it.
            if (unansweredEdit.current) {
                const fresh = await readPost(post.id);
                if (!fresh) {
                    showError(STILL_NO_ANSWER);
                    return false;
                }
                current = fresh;
                setPost(fresh);
                unansweredEdit.current = false;
            }
            text = wellFormed(text);
            // A comment stays in the realm of its discussion, whatever is picked.
            const sameRealm =
                current.parent != undefined ||
                (realm || "") == (current.realm || "");
            // Nothing was changed, so nothing is sent: no price, and no older version that
            // equals the newest one. A picture the post holds already is no change either.
            const stored = Object.keys(current.files || {}).map((key) =>
                key.slice(0, key.lastIndexOf("@")),
            );
            if (
                text == current.body &&
                blobs.every(([id]) => stored.includes(id)) &&
                sameRealm
            ) {
                window.resetUI();
                location.href = `#/post/${current.id}`;
                return true;
            }
            let patch;
            try {
                patch = getPatch(text, current.body);
            } catch (error) {
                console.error(error);
                showError(
                    "This change couldn't be prepared, so nothing was sent. Please try again.",
                );
                return false;
            }
            // The app measures a change in bytes and refuses a longer one.
            if (
                new TextEncoder().encode(patch).length >
                window.backendCache.config.max_post_length
            ) {
                showNote(
                    "This edit changes too much at once. Please save it in two steps.",
                );
                return false;
            }
            if (!fitsOneMessage("edit", [text, patch], blobs)) return false;
            let response: any = await window.api.edit_post(
                current.id,
                text,
                blobs,
                patch,
                optionalRealm,
            );
            if (!response || response.Err == UNCLEAR_RESULT) {
                // Nobody knows whether the edit was saved. The post tells: a saved edit left
                // this text and one more older version.
                unansweredEdit.current = true;
                let saved = false;
                for (let attempt = 0; attempt < 3 && !saved; attempt++) {
                    if (attempt > 0)
                        await new Promise((resolve) =>
                            setTimeout(resolve, 2000),
                        );
                    const fresh = await readPost(current.id);
                    saved =
                        !!fresh &&
                        fresh.body == text &&
                        fresh.patches.length > current.patches.length;
                }
                if (!saved) {
                    showError(NO_ANSWER_YET);
                    return false;
                }
                unansweredEdit.current = false;
            } else if (failed(response)) return false;
            postId = current.id;
        } else {
            const postSize =
                text.length +
                blobs.reduce((acc, [_, blob]) => acc + blob.length, 0);
            const made = await sendOnce(text, undefined, async () => {
                // If the post has too many blobs, upload them separately.
                if (postSize > MAX_POST_SIZE_BYTES) {
                    const prepared: any = await window.api.add_post_data(
                        text,
                        optionalRealm,
                        encodeExtension(extension),
                    );
                    if (!prepared || "Err" in prepared) return prepared;
                    const results: any[] = await Promise.all(
                        blobs.map(([id, blob]) =>
                            window.api.add_post_blob(id, blob),
                        ),
                    );
                    const error = results.findIndex(
                        (result) => !result || "Err" in result,
                    );
                    if (error >= 0) return results[error];
                    return await window.api.commit_post();
                }
                return await window.api.add_post(
                    text,
                    blobs,
                    [],
                    optionalRealm,
                    encodeExtension(extension),
                );
            });
            if (made == null) return false;
            // This is the rare case when a blob triggers the creation of a new bucket. The post
            // exists at this point, so nothing in here may fail.
            try {
                if (window.backendCache.stats.buckets?.length === 0)
                    await window.reloadCache();
            } catch (error) {
                console.error(error);
            }
            postId = made;
            postMade(made);
        }
        // The cost went off the credits: the account is read again.
        window.reloadUser();
        window.resetUI();
        location.href = `#/post/${postId}`;
        return true;
    };

    if (notFound) return <NotFound />;
    if (id != undefined && !isNaN(id) && !post) return null;
    // Said before anything is written, not after SEND.
    if (post && post.patches.length >= MAX_OLDER_VERSIONS)
        return (
            <div className="spaced top_spaced">
                <div className="banner vertically_spaced">
                    This post was edited {MAX_OLDER_VERSIONS} times, which is
                    the most a post can be. It can't be changed any more.
                </div>
            </div>
        );

    return (
        <div className="spaced top_spaced">
            <Form
                submitCallback={callback}
                postId={id}
                content={post?.body || ""}
                urls={filesToUrls(post?.files || {})}
                expanded={true}
                repost={repost}
                realmArg={post?.realm || currentRealm()}
                edited={
                    post && {
                        poll: !!post.extension && "Poll" in post.extension,
                        comment: post.parent != undefined,
                    }
                }
            />
            <h3>Tips</h3>
            <ul className="running_text">
                <li>
                    Use{" "}
                    <a target="_blank" href="https://commonmark.org/help/">
                        Markdown
                    </a>{" "}
                    for formatting.
                </li>
                <li>
                    Use <code>#hashtags</code> if you want your post to appear
                    in the corresponding tag-feed.
                </li>
                <li>
                    For long posts, use three empty lines to separate the upper
                    part of the post from the long body.
                </li>
                <li>You can drag and drop images into the text area.</li>
                <li>
                    Group images together and separate from the rest by new
                    lines to create galleries.
                </li>
                <li>Use the #NSFW hashtag to mask your content by default.</li>
            </ul>
        </div>
    );
};

const encodeExtension = (extension?: Extension) =>
    extension ? [new TextEncoder().encode(JSON.stringify(extension))] : [];
