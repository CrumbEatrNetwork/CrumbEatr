import * as React from "react";
import { HeadBar, MoreButton, userChanged } from "./common";
import { Content } from "./content";
import { BellOff, Close } from "./icons";
import { PostView } from "./post";
import { Notification, PostId, User } from "./types";

// The notifications closed in this session. An answer about the account that was already on its
// way when one of them was closed still lists it as unread.
const closed = new Set<number>();

export const markClosedNotifications = (user: User) =>
    closed.forEach((id) => {
        if (id in user.notifications) user.notifications[id][1] = true;
    });

const clearNotifications = (ids: number[]) => {
    ids.forEach((id) => closed.add(id));
    window.api.call<any>("clear_notifications", ids).then((response) => {
        // The backend didn't get it: the next read of the account shows them again.
        if (response && "Err" in response)
            ids.forEach((id) => closed.delete(id));
    });
};

// For a notification that was read some other way, by a tap on the device for example: closes the
// entries about the place the tap led to, which is a post, a thread or a member's page.
export const closeNotificationsAbout = (place: string) => {
    const entries = window.user?.notifications;
    if (!entries) return;
    const post = place.match(/^#\/(?:post|thread)\/(\d+)$/);
    const member = place.match(/^#\/user\/([A-Za-z0-9]+)$/);
    const ids = Object.keys(entries)
        .map(Number)
        .filter((id) => {
            const [message, read] = entries[id];
            if (read) return false;
            if (post && "NewPost" in message)
                return message.NewPost[1] == Number(post[1]);
            if (member && "Generic" in message)
                return message.Generic.startsWith(`@${member[1]} followed you`);
            return false;
        });
    if (!ids.length) return;
    clearNotifications(ids);
    ids.forEach((id) => (entries[id][1] = true));
    userChanged();
};

export const Inbox = () => {
    const [inbox, setInbox] = React.useState<{
        [key: string]: [Notification, boolean];
    }>(window.user.notifications);
    const [closing, setClosing] = React.useState(0);
    const [showArchive, setShowArchive] = React.useState(false);
    const ids = Object.keys(inbox);
    ids.reverse();
    if (ids.length == 0) {
        location.href = "#/";
    }

    const closeNotifications = (k: number, callback?: () => void) => {
        setClosing(k);
        setTimeout(() => {
            clearNotifications([k]);
            if (callback) callback();
            let inbox = window.user.notifications;
            if (k in inbox) inbox[k][1] = true;
            setInbox({ ...inbox });
            userChanged();
        }, 80);
    };

    const displayEntry = (k: number, archive?: boolean) => {
        const message = inbox[k][0];
        let msg = "";
        let id: PostId | null = null;
        if ("Generic" in message) {
            msg = message.Generic;
        } else if ("NewPost" in message) {
            id = message.NewPost[1];
            msg = message.NewPost[0];
        } else if ("Conditional" in message) {
            const payload = message.Conditional[1];
            if ("ReportOpen" in payload) id = payload.ReportOpen;
            else if ("Proposal" in payload) id = payload.Proposal;
            msg = message.Conditional[0];
        } else if ("WatchedPostEntries" in message) {
            id = message.WatchedPostEntries[0];
            msg = `\`${
                message.WatchedPostEntries[1].length
            }\` new thread update(s) on a watched post: ${message.WatchedPostEntries[1]
                .map((id) => `[#${id}](#/thread/${id})`)
                .join(", ")}`;
        }
        return (
            <div
                key={k}
                className={
                    "inbox feed_item " + (closing == k ? " fadeout" : undefined)
                }
            >
                <div className="row_container">
                    <Content
                        value={msg}
                        linksOnly={true}
                        classNameArg="medium_text left_spaced right_spaced max_width_col"
                    />
                    {!archive && (
                        <>
                            {"WatchedPostEntries" in message && (
                                <button
                                    className="unselected"
                                    title="Stop watching"
                                    onClick={() =>
                                        closeNotifications(k, () =>
                                            window.api.call(
                                                "toggle_following_post",
                                                id,
                                            ),
                                        )
                                    }
                                >
                                    <BellOff classNameArg="accent" />
                                </button>
                            )}
                            <button
                                className="unselected right_half_spaced"
                                title="Clear"
                                onClick={() => closeNotifications(k)}
                            >
                                <Close classNameArg="action" />
                            </button>
                        </>
                    )}
                </div>
                {id != undefined && (
                    <PostView
                        id={id}
                        isFeedItem={true}
                        // Anybody can make a post show up here, with a mention for example.
                        linksOnly={true}
                        highlighted={
                            "WatchedPostEntries" in message
                                ? message.WatchedPostEntries[1]
                                : undefined
                        }
                    />
                )}
            </div>
        );
    };

    const fresh = ids.filter((id) => !inbox[id][1]);
    const archived = ids.filter((id) => inbox[id][1]);

    return (
        <>
            <HeadBar
                title="INBOX"
                content={
                    <button
                        onClick={() => {
                            clearNotifications(
                                Object.keys(inbox).map((id) => Number(id)),
                            );
                            window.user.notifications = {};
                            userChanged();
                            location.href = "#/";
                        }}
                    >
                        CLEAR ALL
                    </button>
                }
            />
            {fresh.length == 0 && (
                <h1 className="text_centered vertically_spaced">
                    Inbox Zero Achieved! 🛸
                </h1>
            )}
            {fresh.map((id) => displayEntry(Number(id)))}
            {!showArchive && archived.length > 0 && (
                <MoreButton callback={async () => setShowArchive(true)} />
            )}
            {showArchive && archived.length > 0 && (
                <div style={{ opacity: 0.65 }}>
                    <h2 className="spaced">Archive</h2>
                    {archived.map((id) => displayEntry(Number(id), true))}
                </div>
            )}
        </>
    );
};
