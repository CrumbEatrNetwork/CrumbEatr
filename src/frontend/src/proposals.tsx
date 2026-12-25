import {
    HeadBar,
    Loading,
    ButtonWithLoading,
    timeAgo,
    token,
    userList,
    percentage,
    FileUploadInput,
    tokenBalance,
    NotFound,
    tokens,
    hex,
    UserLink,
    secondsSince,
} from "./common";
import * as React from "react";
import { Content } from "./content";
import { HourGlass } from "./icons";
import { PostFeed } from "./post_feed";
import { PostId, Proposal } from "./types";

const REPO_RELEASE =
    "https://github.com/CrumbEatrNetwork/CrumbEatr/releases/latest";
const REPO_COMMIT = "https://github.com/CrumbEatrNetwork/CrumbEatr/commit";

// The keys are the names of the payloads in the backend.
enum ProposalType {
    ICPTransfer = "ICP TRANSFER",
    AddRealmController = "ADD REALM CONTROLLER",
    Fund = "FUND",
    Reward = "REWARD",
    Release = "RELEASE",
}

export const Proposals = () => {
    const [proposalType, setProposalType] = React.useState<ProposalType | null>(
        null,
    );
    const [receiver, setReceiver] = React.useState("");
    const [fundingAmount, setFundingAmount] = React.useState("");
    const [icpAmount, setICPAmount] = React.useState("");
    const [userName, setUserName] = React.useState("");
    const [realmId, setRealmId] = React.useState("");
    const [binary, setBinary] = React.useState(null);
    const [commit, setCommit] = React.useState("");
    const [proposal, setProposal] = React.useState(null);
    const [description, setDescription] = React.useState("");

    // The fields below the description start empty in every form, and they show what is stored:
    // a form sends what it shows.
    const openForm = (type: ProposalType | null) => {
        if (type == proposalType) return;
        setReceiver("");
        setFundingAmount("");
        setICPAmount("");
        setCommit("");
        setBinary(null);
        setProposalType(type);
    };

    return (
        <>
            <HeadBar
                title="PROPOSALS"
                shareLink="proposals"
                menu={true}
                burgerTestId="proposals-burger-button"
                content={
                    <div className="two_columns_grid">
                        {Object.values(ProposalType)
                            .filter(
                                (id) =>
                                    id !== ProposalType.Release ||
                                    window.user?.dev,
                            )
                            .map((id) => (
                                <button
                                    key={id}
                                    className="max_width_col"
                                    onClick={() => openForm(id)}
                                >
                                    {id}
                                </button>
                            ))}
                    </div>
                }
            />
            <div className="vertically_spaced">
                {proposalType && (
                    <div className="column_container spaced">
                        <h1>NEW PROPOSAL: {proposalType?.toString()}</h1>
                        <div className="bottom_half_spaced">DESCRIPTION</div>
                        <textarea
                            className="bottom_spaced"
                            rows={10}
                            value={description}
                            onChange={(event) =>
                                setDescription(event.target.value)
                            }
                        ></textarea>
                        {description && (
                            <Content
                                value={description}
                                preview={true}
                                classNameArg="bottom_spaced framed"
                            />
                        )}
                    </div>
                )}
                {proposalType == ProposalType.AddRealmController && (
                    <div className="spaced column_container">
                        <div className="vcentered bottom_half_spaced">
                            NEW CONTROLLER
                            <input
                                type="text"
                                className="left_spaced max_width_col"
                                value={userName}
                                onChange={async (ev) => {
                                    setUserName(ev.target.value);
                                }}
                            />
                        </div>
                        <div className="vcentered bottom_half_spaced">
                            REALM
                            <input
                                type="text"
                                className="left_spaced max_width_col"
                                value={realmId}
                                onChange={async (ev) => {
                                    setRealmId(ev.target.value);
                                }}
                            />
                        </div>
                        <ButtonWithLoading
                            classNameArg="top_spaced active"
                            onClick={async () => {
                                if (!description || !userName || !realmId) {
                                    alert("Error: incomplete data.");
                                    return;
                                }
                                const userEntry = Object.entries(
                                    window.backendCache.users,
                                ).find(
                                    ([_, name]) =>
                                        name.toLowerCase() ==
                                        userName.toLowerCase(),
                                );
                                if (!userEntry) {
                                    alert(`No user ${userName} found!`);
                                    return;
                                }
                                let response = await window.api.call<any>(
                                    "propose_add_realm_controller",
                                    description,
                                    Number(userEntry[0]),
                                    realmId.toUpperCase(),
                                );
                                if ("Err" in response) {
                                    alert(`Error: ${response.Err}`);
                                    return;
                                }
                                openForm(null);
                                setProposal(response.Ok);
                            }}
                            label="SUBMIT"
                        />
                    </div>
                )}
                {proposalType == ProposalType.ICPTransfer && (
                    <div className="spaced column_container">
                        <div className="vcentered bottom_half_spaced">
                            RECEIVER
                            <input
                                type="text"
                                className="left_spaced max_width_col"
                                value={receiver}
                                onChange={async (ev) => {
                                    setReceiver(ev.target.value.toString());
                                }}
                            />
                        </div>
                        <div className="vcentered bottom_half_spaced">
                            ICP AMOUNT (MAX.{" "}
                            {window.backendCache.config.proposal_max_icp})
                            <input
                                type="text"
                                className="left_spaced max_width_col"
                                value={icpAmount}
                                onChange={async (ev) => {
                                    setICPAmount(ev.target.value);
                                }}
                            />
                        </div>
                        <ButtonWithLoading
                            classNameArg="top_spaced active"
                            onClick={async () => {
                                const amount = Number(icpAmount);
                                if (!description || !receiver || !amount) {
                                    alert("Error: incomplete data.");
                                    return;
                                }
                                let response = await window.api.call<any>(
                                    "propose_icp_transfer",
                                    description,
                                    receiver,
                                    amount.toString(),
                                );
                                if ("Err" in response) {
                                    alert(`Error: ${response.Err}`);
                                    return;
                                }
                                openForm(null);
                                setProposal(response.Ok);
                            }}
                            label="SUBMIT"
                        />
                    </div>
                )}
                {proposalType == ProposalType.Reward && (
                    <div className="spaced column_container">
                        <div className="vcentered bottom_half_spaced">
                            RECEIVER
                            <input
                                type="text"
                                className="left_spaced max_width_col"
                                value={receiver}
                                onChange={async (ev) => {
                                    setReceiver(ev.target.value.toString());
                                }}
                            />
                        </div>
                        <ButtonWithLoading
                            classNameArg="top_spaced active"
                            onClick={async () => {
                                if (!description || !receiver) {
                                    alert("Error: incomplete data.");
                                    return;
                                }
                                let response = await window.api.call<any>(
                                    "propose_reward",
                                    description,
                                    receiver,
                                );
                                if ("Err" in response) {
                                    alert(`Error: ${response.Err}`);
                                    return;
                                }
                                openForm(null);
                                setProposal(response.Ok);
                            }}
                            label="SUBMIT"
                        />
                    </div>
                )}
                {proposalType == ProposalType.Fund && (
                    <div className="spaced column_container">
                        <div className="vcentered bottom_half_spaced">
                            RECEIVER
                            <input
                                type="text"
                                className="left_spaced max_width_col"
                                value={receiver}
                                onChange={async (ev) => {
                                    setReceiver(ev.target.value);
                                }}
                            />
                        </div>
                        <div className="vcentered bottom_half_spaced">
                            TOKEN AMOUNT
                            <input
                                type="text"
                                className="left_spaced max_width_col"
                                value={fundingAmount}
                                onChange={async (ev) => {
                                    setFundingAmount(ev.target.value);
                                }}
                            />
                        </div>
                        <ButtonWithLoading
                            classNameArg="top_spaced active"
                            onClick={async () => {
                                const amount = Number(fundingAmount);
                                if (!description || !receiver || !amount) {
                                    alert("Error: incomplete data.");
                                    return;
                                }
                                let response = await window.api.call<any>(
                                    "propose_funding",
                                    description,
                                    receiver,
                                    amount,
                                );
                                if ("Err" in response) {
                                    alert(`Error: ${response.Err}`);
                                    return;
                                }
                                openForm(null);
                                setProposal(response.Ok);
                            }}
                            label="SUBMIT"
                        />
                    </div>
                )}
                {proposalType == ProposalType.Release && (
                    <div className="spaced column_container">
                        <div className="vcentered bottom_half_spaced">
                            COMMIT
                            <input
                                type="text"
                                className="left_spaced max_width_col"
                                value={commit}
                                onChange={async (ev) => {
                                    setCommit(ev.target.value);
                                }}
                            />
                        </div>
                        <div className="vcentered bottom_half_spaced">
                            BINARY{" "}
                            <FileUploadInput
                                classNameArg="left_spaced max_width_col"
                                callback={setBinary as unknown as any}
                            />
                        </div>
                        <ButtonWithLoading
                            classNameArg="top_spaced active"
                            onClick={async () => {
                                if (!description || !binary) {
                                    alert("Error: incomplete data.");
                                    return;
                                }
                                const response: any =
                                    await window.api.propose_release(
                                        description,
                                        commit,
                                        binary,
                                    );
                                if ("Err" in response) {
                                    alert(`Error: ${response.Err}`);
                                    return;
                                }
                                openForm(null);
                                setProposal(response.Ok);
                            }}
                            label="SUBMIT"
                        />
                    </div>
                )}
            </div>
            <PostFeed
                heartbeat={proposal}
                useList={true}
                feedLoader={async (page) =>
                    await window.api.query("proposals", page)
                }
                // Proposals come in pages of ten.
                hasMore={(_, loaded) => loaded >= 10}
            />
        </>
    );
};

const timeLeft = (hours: number) =>
    hours > 48
        ? `${Math.ceil(hours / 24)} DAYS`
        : hours > 1
          ? `${Math.ceil(hours)} HOURS`
          : "LESS THAN AN HOUR";

const VotingRules = () => {
    const {
        proposal_approval_threshold,
        proposal_quorum,
        proposal_voting_period_days,
        proposal_min_voting_hours,
    } = window.backendCache.config;
    return (
        <div className="small_text bottom_spaced">
            A proposal is accepted as soon as it has the support of{" "}
            {proposal_approval_threshold}% of the voting power
            {proposal_min_voting_hours > 0 &&
                `, but not within the first ${proposal_min_voting_hours} hours`}
            . After {proposal_voting_period_days} days,{" "}
            {proposal_approval_threshold}% of all votes are enough if they
            represent at least {proposal_quorum}% of the voting power. It's
            rejected as soon as {100 - proposal_approval_threshold}% of the
            voting power is against it.
        </div>
    );
};

export const ProposalView = ({
    id,
    postId,
    startWatching,
}: {
    id: number;
    postId: PostId;
    startWatching: () => void;
}) => {
    const users = window.backendCache.users;
    const [status, setStatus] = React.useState(0);
    const [proposal, setProposal] = React.useState<Proposal>();

    const loadState = async () => {
        const result = await window.api.query<any>("proposal", id);
        // The history of proposals was lost once, so the number in an old post
        // can belong to a newer proposal.
        if ("Err" in result || result.Ok.post_id != postId) {
            setStatus(-1);
            return;
        }
        setStatus(1);
        setProposal(result.Ok);
        return result.Ok;
    };

    React.useEffect(() => {
        loadState();
    }, []);

    if (status < 0) return <NotFound />;
    if (!proposal || status == 0) return <Loading />;
    // @ts-ignore
    if (proposal.payload == "Noop")
        return <div className="banner">UNSUPPORTED PROPOSAL TYPE</div>;

    const statusEmoji = (status: string) => {
        return (
            { OPEN: "✨", REJECTED: "🟥", CANCELLED: "❌", EXECUTED: "✅" }[
                status
            ] || <HourGlass />
        );
    };

    const vote = async (proposal: Proposal, adopted: boolean) => {
        let data;
        if (adopted) {
            if ("Release" in proposal.payload) {
                data = prompt(
                    "Please enter the build hash from the source code commit mentioned in the proposal " +
                        "(this proves that the proposer uploaded the binary that can be reproduced from this source code):",
                );
                if (!data) return;
            }
            if ("Reward" in proposal.payload) {
                const { max_funding_amount, token_symbol } =
                    window.backendCache.config;
                const cap = token(
                    max_funding_amount /
                        window.backendCache.stats.minting_ratio,
                );
                data = prompt(
                    `Please enter the amount of ${token_symbol} tokens which would be an appropriate reward for the efforts described (max. ${cap} ${token_symbol}):`,
                );
                if (!data) return;
                if (
                    !confirm(
                        `You vote for issuing the reward of ${data} tokens.`,
                    )
                )
                    return;
            }
        }
        const result = await window.api.call<any>(
            "vote_on_proposal",
            proposal.id,
            adopted,
            data || "",
        );
        if ("Err" in result) {
            alert(`Error: ${result.Err}`);
            return;
        }
        startWatching();
        await loadState();
    };

    const voted =
        !window.user ||
        proposal.bulletins.some((vote) => window.user.id == vote[0]);
    const adopted = proposal.bulletins.reduce(
        (acc, [_, adopted, votes]) => (adopted ? acc + votes : acc),
        0,
    );
    const rejected = proposal.bulletins.reduce(
        (acc, [_, adopted, votes]) => (!adopted ? acc + votes : acc),
        0,
    );
    const open = proposal.status == "Open";
    const commit =
        "Release" in proposal.payload ? proposal.payload.Release.commit : null;
    const hash =
        "Release" in proposal.payload ? proposal.payload.Release.hash : null;
    const hoursLeft =
        window.backendCache.config.proposal_voting_period_days * 24 -
        secondsSince(proposal.timestamp) / 3600;
    const propStatus = proposal.status.toUpperCase();
    return (
        <div
            key={proposal.timestamp.toString()}
            className="post_extension column_container"
            data-testid="extension-proposal"
        >
            <div className="bottom_half_spaced">
                ID: <code>{proposal.id}</code>
            </div>
            <div className="bottom_half_spaced">
                TYPE:{" "}
                <strong>
                    {
                        // @ts-ignore
                        ProposalType[Object.keys(proposal.payload)[0]]
                    }
                </strong>
            </div>
            <div className="bottom_half_spaced">
                PROPOSER: <UserLink id={proposal.proposer} />
            </div>
            <div className="bottom_half_spaced">
                CREATED: {timeAgo(proposal.timestamp)}
            </div>
            <div className="bottom_spaced">
                STATUS: {statusEmoji(propStatus)}{" "}
                <span className={open ? "accent" : undefined}>
                    {propStatus}
                </span>
            </div>
            {"Release" in proposal.payload && (
                <div className="bottom_spaced">
                    {commit && (
                        <div className="row_container bottom_half_spaced">
                            COMMIT:
                            <a
                                className="left_half_spaced breakable"
                                href={
                                    open
                                        ? REPO_RELEASE
                                        : `${REPO_COMMIT}/${proposal.payload.Release.commit}`
                                }
                            >
                                {commit}
                            </a>
                        </div>
                    )}
                    {!open && (
                        <div className="row_container">
                            <span>HASH:</span>
                            <code className="left_half_spaced breakable">
                                {hash}
                            </code>
                        </div>
                    )}
                </div>
            )}
            {"AddRealmController" in proposal.payload && (
                <>
                    <div className="bottom_half_spaced">
                        NEW CONTROLLER:{" "}
                        <UserLink id={proposal.payload.AddRealmController[1]} />
                    </div>
                    <div className="bottom_spaced">
                        REALM:{" "}
                        <a
                            href={`#/realm/${proposal.payload.AddRealmController[0]}`}
                        >
                            {proposal.payload.AddRealmController[0]}
                        </a>
                    </div>
                </>
            )}
            {"ICPTransfer" in proposal.payload && (
                <>
                    <div className="bottom_half_spaced">
                        RECEIVER:{" "}
                        <code className="breakable">
                            {hex(proposal.payload.ICPTransfer[0])}
                        </code>
                    </div>
                    <div className="bottom_spaced">
                        AMOUNT:{" "}
                        <code>
                            {tokens(
                                Number(proposal.payload.ICPTransfer[1].e8s),
                                8,
                            )}
                        </code>
                    </div>
                </>
            )}
            {"Reward" in proposal.payload && (
                <>
                    <div className="bottom_half_spaced">
                        RECEIVER:{" "}
                        <code className="breakable">
                            {proposal.payload.Reward.receiver}
                        </code>
                    </div>
                    {proposal.status == "Executed" && (
                        <div className="bottom_spaced">
                            TOKENS MINTED:{" "}
                            <code>
                                {tokenBalance(proposal.payload.Reward.minted)}
                            </code>
                        </div>
                    )}
                </>
            )}
            {"Fund" in proposal.payload && (
                <>
                    <div className="bottom_half_spaced">
                        RECEIVER:{" "}
                        <code className="breakable">
                            {proposal.payload.Fund[0]}
                        </code>
                    </div>
                    <div className="bottom_spaced">
                        AMOUNT:{" "}
                        <code>{tokenBalance(proposal.payload.Fund[1])}</code>
                    </div>
                </>
            )}
            <div className="bottom_spaced">
                EFFECTIVE VOTING POWER:{" "}
                <code>{token(proposal.voting_power)}</code>
            </div>
            {open && (
                <>
                    <div className="bottom_half_spaced">
                        {hoursLeft > 0 ? (
                            <>
                                VOTING ENDS IN:{" "}
                                <strong>{timeLeft(hoursLeft)}</strong>
                            </>
                        ) : (
                            <strong>THE VOTING HAS ENDED</strong>
                        )}
                    </div>
                    <VotingRules />
                </>
            )}
            <div className="bottom_spaced">
                <div className="bottom_half_spaced">
                    ACCEPTED:{" "}
                    <b
                        className={`right_half_spaced ${
                            adopted > rejected && open ? "accent" : undefined
                        }`}
                    >
                        {token(adopted)}
                    </b>
                    ({percentage(adopted, proposal.voting_power)})
                </div>
                <div className="small_text">
                    {users &&
                        userList(
                            proposal.bulletins
                                .filter((vote) => vote[1])
                                .map((vote) => vote[0]),
                        )}
                </div>
            </div>
            <div className="bottom_spaced">
                <div className="bottom_half_spaced">
                    REJECTED:{" "}
                    <b
                        className={`right_half_spaced ${
                            adopted < rejected && open ? "accent" : undefined
                        }`}
                    >
                        {token(rejected)}
                    </b>
                    ({percentage(rejected, proposal.voting_power)})
                </div>
                <div className="small_text">
                    {users &&
                        userList(
                            proposal.bulletins
                                .filter((vote) => !vote[1])
                                .map((vote) => vote[0]),
                        )}
                </div>
            </div>
            {window.user && open && !voted && hoursLeft > 0 && (
                <>
                    <div className="row_container">
                        <ButtonWithLoading
                            onClick={async () =>
                                confirm(
                                    "You're rejecting the proposal. Please confirm.",
                                ) && (await vote(proposal, false))
                            }
                            classNameArg="max_width_col large_text"
                            label="REJECT"
                        />
                        <ButtonWithLoading
                            onClick={() => vote(proposal, true)}
                            classNameArg="max_width_col large_text"
                            label="ACCEPT"
                        />
                    </div>
                </>
            )}
            {window.user &&
                (window.user.id == proposal.proposer || window.user.id == 0) &&
                open && (
                    <ButtonWithLoading
                        onClick={async () => {
                            if (
                                !confirm(
                                    "You're canceling the proposal. Please confirm.",
                                )
                            )
                                return;
                            await window.api.call(
                                "cancel_proposal",
                                proposal.id,
                            );
                            location.reload();
                        }}
                        classNameArg="top_spaced max_width_col large_text"
                        label="CANCEL"
                    />
                )}
        </div>
    );
};
