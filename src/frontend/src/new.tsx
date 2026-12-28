import * as React from "react";
import { Form } from "./form";
import {
    failed,
    fitsOneMessage,
    getPatch,
    loadPosts,
    currentRealm,
    MAX_POST_SIZE_BYTES,
    NotFound,
} from "./common";
import { Extension, Post, PostId } from "./types";
import { filesToUrls, postMade } from "./post";
import { wellFormed } from "./patch";
import { showError, showNote } from "./notice";

// The app keeps this many older versions of a post and refuses an edit after that.
const MAX_OLDER_VERSIONS = 10;

export const PostSubmissionForm = ({
    id,
    repost,
}: {
    id?: PostId;
    repost?: PostId;
}) => {
    const [post, setPost] = React.useState<Post>();
    const [notFound, setNotFound] = React.useState(false);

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
            text = wellFormed(text);
            // A comment stays in the realm of its discussion, whatever is picked.
            const sameRealm =
                post.parent != undefined || (realm || "") == (post.realm || "");
            // Nothing was changed, so nothing is sent: no price, and no older version that
            // equals the newest one.
            if (text == post.body && blobs.length == 0 && sameRealm) {
                window.resetUI();
                location.href = `#/post/${post.id}`;
                return true;
            }
            let patch;
            try {
                patch = getPatch(text, post.body);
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
                post.id,
                text,
                blobs,
                patch,
                optionalRealm,
            );
            if (failed(response)) return false;
            postId = post.id;
        } else {
            const postSize =
                text.length +
                blobs.reduce((acc, [_, blob]) => acc + blob.length, 0);
            let result: any;
            // If the post has too many blobs, upload them separately.
            if (postSize > MAX_POST_SIZE_BYTES) {
                result = await window.api.add_post_data(
                    text,
                    optionalRealm,
                    encodeExtension(extension),
                );
                if (failed(result)) return false;
                const results: any[] = await Promise.all(
                    blobs.map(([id, blob]) =>
                        window.api.add_post_blob(id, blob),
                    ),
                );
                const error = results.findIndex(
                    (result) => !result || "Err" in result,
                );
                if (error >= 0) {
                    failed(results[error]);
                    return false;
                }
                result = await window.api.commit_post();
            } else {
                result = await window.api.add_post(
                    text,
                    blobs,
                    [],
                    optionalRealm,
                    encodeExtension(extension),
                );
            }
            if (failed(result)) return false;
            // This is the rare case when a blob triggers the creation of a new bucket. The post
            // exists at this point, so nothing in here may fail.
            try {
                if (window.backendCache.stats.buckets?.length === 0)
                    await window.reloadCache();
            } catch (error) {
                console.error(error);
            }
            postId = result.Ok;
            postMade(Number(postId));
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
