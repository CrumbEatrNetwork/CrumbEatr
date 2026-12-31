import * as React from "react";
import { ButtonWithLoading, userList } from "./common";
import { Content } from "./content";
import { Poll, Post, PostId, UserId } from "./types";
import { showError } from "./notice";

// Anonymous votes are stored as numbers that no user has: from just below
// Number.MAX_SAFE_INTEGER down, in older polls also one that is even bigger.
const FIRST_ANONYMOUS = 2 ** 52;

const voterList = (ids: UserId[] = []) => {
    const named = ids.filter((id) => id < FIRST_ANONYMOUS);
    const anonymous = ids.length - named.length;
    return (
        <>
            {userList(named)}
            {anonymous > 0 && (
                <span>
                    {named.length > 0 && ", "}
                    {anonymous} anonymous
                </span>
            )}
        </>
    );
};

export const PollView = ({
    poll,
    post_id,
    created,
    linksOnly,
}: {
    poll: Poll;
    post_id?: PostId;
    created: number | BigInt;
    // For polls shown to people who didn't ask for them, see `Content`.
    linksOnly?: boolean;
}) => {
    const [vote, setVote] = React.useState<number | null>(null);
    const [data, setData] = React.useState(poll);
    const [revoteMode, setRevoteMode] = React.useState(false);

    React.useEffect(() => setData(poll), [poll]);

    const radio_group_name = post_id ? `${post_id}-poll` : "poll";
    const user_id = window.user?.id;
    const votedAnonymously =
        data.voters.includes(user_id) &&
        !Object.values(data.votes).flat().includes(user_id);
    const voted =
        !revoteMode &&
        (Object.values(data.votes).flat().includes(user_id) ||
            votedAnonymously);

    const totalVotes = Object.values(data.votes)
        .map((votes) => votes.length)
        .reduce((acc, e) => acc + e, 0);
    const createdHoursAgo = Math.floor(
        (Number(new Date()) - Number(created) / 1000000) / 1000 / 3600,
    );
    const expired = createdHoursAgo >= poll.deadline;
    const canChangeVote =
        !votedAnonymously &&
        voted &&
        poll.deadline - createdHoursAgo >
            window.backendCache.config.poll_revote_deadline_hours;
    const showVoting = !isNaN(user_id) && !voted && !expired;
    const keyWithMaxVal = (obj: { [key: number]: number }) =>
        Object.keys(obj).reduce(
            ([maxKey, maxVal]: any, key: any) =>
                obj[key] > maxVal ? [key, obj[key]] : [maxKey, maxVal],
            [null, 0],
        )[0];
    // There is no result before the poll is concluded, or if nobody with tokens voted.
    const winnerByVP = keyWithMaxVal(data.weighted_by_tokens || {});

    return (
        <div className="column_container post_extension" data-meta="skipClicks">
            {data.options.map((option, id) => {
                const votes = (data.votes[id] || []).length;
                const pc =
                    totalVotes > 0 ? Math.ceil((votes / totalVotes) * 100) : 0;
                return (
                    <label
                        key={id}
                        className={showVoting ? "vcentered" : undefined}
                        style={{
                            display: "flex",
                            flexDirection: showVoting ? "row" : "column",
                        }}
                    >
                        {showVoting && (
                            <input
                                type="radio"
                                value={id}
                                name={radio_group_name}
                                className="right_spaced"
                                style={{ marginTop: 0 }}
                                onChange={(e) => {
                                    if (post_id == undefined || !window.user)
                                        return;
                                    setVote(Number(e.target.value));
                                }}
                            />
                        )}
                        <Content
                            classNameArg="max_width_col clickable"
                            value={option}
                            linksOnly={linksOnly}
                        />
                        {!showVoting && (
                            <div
                                className="column_container"
                                style={{ margin: "0.5em" }}
                            >
                                <div className="vcentered small_text">
                                    <span
                                        className="right_half_spaced"
                                        style={{
                                            width: "6em",
                                            textAlign: "right",
                                            alignSelf: "flex-start",
                                        }}
                                    >
                                        <code className="right_half_spaced">
                                            {votes}
                                        </code>
                                        <code>({pc}%)</code>
                                    </span>
                                    <div className="max_width_col">
                                        <div
                                            style={{
                                                width: `${pc}%`,
                                                height: "0.6em",
                                                marginTop: "0.1em",
                                            }}
                                            className="active"
                                        ></div>
                                        <div className="small_text top_half_spaced">
                                            {voterList(data.votes[id])}
                                        </div>
                                    </div>
                                </div>
                            </div>
                        )}
                    </label>
                );
            })}
            {vote != null && (!voted || revoteMode) && (
                <div className="row_container">
                    {[
                        ["SUBMIT ANONYMOUSLY", true],
                        ["SUBMIT", false],
                    ].map(([label, anonymously]: any) => (
                        <ButtonWithLoading
                            key={label}
                            classNameArg="top_spaced bottom_spaced max_width_col"
                            onClick={async () => {
                                const list = poll.votes[vote] || [];
                                const entry = anonymously
                                    ? Number.MAX_SAFE_INTEGER
                                    : user_id;
                                window.api
                                    .call<any>(
                                        "vote_on_poll",
                                        post_id,
                                        vote,
                                        anonymously,
                                    )
                                    .then(async (response) => {
                                        if (response && !("Err" in response))
                                            return;
                                        showError(
                                            `${response ? response.Err : "No answer"}!`,
                                        );
                                        // The vote was drawn ahead of the answer: back to the
                                        // poll as it really is, or at least without that vote.
                                        const posts = await window.api.query<
                                            Post[]
                                        >("posts", [post_id]);
                                        const extension =
                                            posts && posts[0]?.extension;
                                        if (extension && "Poll" in extension)
                                            Object.assign(poll, extension.Poll);
                                        else {
                                            const drawn =
                                                list.lastIndexOf(entry);
                                            if (drawn >= 0)
                                                list.splice(drawn, 1);
                                            const voter =
                                                poll.voters.lastIndexOf(
                                                    user_id,
                                                );
                                            if (voter >= 0)
                                                poll.voters.splice(voter, 1);
                                        }
                                        setData({ ...poll });
                                    });
                                list.push(entry);
                                poll.votes[vote] = list;
                                poll.voters.push(user_id);
                                setRevoteMode(false);
                                setData({ ...poll });
                            }}
                            label={label}
                        />
                    ))}
                </div>
            )}
            {!expired && (
                <span className="top_spaced small_text text_centered">
                    <span style={{ opacity: 0.7 }}>
                        EXPIRES IN {printDelta(data.deadline - createdHoursAgo)}
                    </span>
                    {canChangeVote && (
                        <>
                            &nbsp;&nbsp;&middot;&nbsp;&nbsp;
                            <a
                                href="#"
                                onClick={(e) => {
                                    e.preventDefault();
                                    Object.entries(poll.votes).forEach(
                                        ([option, voters]) => {
                                            poll.votes[Number(option)] =
                                                voters.filter(
                                                    (id) => id != user_id,
                                                );
                                        },
                                    );
                                    setData({ ...poll });
                                    setRevoteMode(true);
                                }}
                            >
                                CHANGE VOTE
                            </a>
                        </>
                    )}
                </span>
            )}
            {expired && winnerByVP != null && (
                <Content
                    post={false}
                    value={`RESULT BY VP: **${data.options[winnerByVP]}**`}
                    linksOnly={linksOnly}
                />
            )}
        </div>
    );
};

const printDelta = (delta: number) => {
    const days = Math.floor(delta / 24);
    if (days > 0) return `${days} DAY${days == 1 ? "" : "S"}`;
    return `${Math.max(1, delta)}H`;
};
