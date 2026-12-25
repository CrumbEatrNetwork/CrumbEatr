import * as React from "react";
import {
    ICPAccountBalance,
    intFromBEBytes,
    timeAgo,
    hoursTillNext,
    HeadBar,
    userList,
    icpCode,
    IcpAccountLink,
    USD_PER_XDR,
} from "./common";
import { Content } from "./content";
import {
    ActiveUser,
    Binary,
    Box,
    Canister,
    Canisters,
    Cash,
    CashCoin,
    Comment,
    Credits,
    Fire,
    Gear,
    HourGlass,
    Online,
    Post,
    StorageCanister,
    Treasury,
    User,
} from "./icons";

const show = (val: number | BigInt, unit?: string, unit_position?: string) => (
    <code>
        {unit_position == "prefix" && unit}
        {val.toLocaleString()}
        {unit_position != "prefix" && unit}
    </code>
);

type Log = {
    timestamp: BigInt;
    level: string;
    message: string;
};

const TAB_KEY = "logs_tab";

// The regular reports about archived posts have a tab of their own.
const isArchivingReport = ({ level, message }: Log) =>
    level == "ARCHIVING" ||
    (level == "DEBUG" && /^`\d+` posts archived/.test(message));

const TABS: [string, (log: Log) => boolean][] = [
    ["SOCIAL", ({ level }) => level == "INFO"],
    ["TECHNICAL", (log) => log.level != "INFO" && !isArchivingReport(log)],
    ["ARCHIVING", isArchivingReport],
];

export const Dashboard = ({}) => {
    const [logs, setLogs] = React.useState<Log[]>([]);
    const [tab, setTab] = React.useState(
        Number(localStorage.getItem(TAB_KEY)) || 0,
    );

    React.useEffect(() => {
        window.api.query<Log[]>("logs").then((logs) => {
            if (!logs) return;
            let tmp: [Log, number][] = logs.map((entry, i) => [entry, i]);
            tmp.sort(([log1, pos1], [log2, pos2]) => {
                const result = Number(log2.timestamp) - Number(log1.timestamp);
                if (result == 0) return pos2 - pos1;
                return result;
            });
            setLogs(tmp.map(([value]) => value));
        });
    }, []);

    const logSelector = (
        <div className="text_centered vertically_spaced">
            {TABS.map(([label], i) => (
                <button
                    key={label}
                    onClick={() => {
                        localStorage.setItem(TAB_KEY, i.toString());
                        setTab(i);
                    }}
                    className={
                        "medium_text " + (tab == i ? "active" : "unselected")
                    }
                >
                    {label}
                </button>
            ))}
        </div>
    );

    const { config, stats } = window.backendCache;
    return (
        <>
            <HeadBar title="DASHBOARD" shareLink="dashboard" />
            <div className="text_centered vertically_spaced">
                <div className="dynamic_table">
                    <div className="db_cell">
                        <label>
                            <User /> USERS
                        </label>
                        {show(stats.users)}
                    </div>
                    <div className="db_cell">
                        <label>
                            <ActiveUser /> ACTIVE (7d)
                        </label>
                        {show(stats.active_users)}
                    </div>
                    <div className="db_cell">
                        <label>
                            <Online /> ONLINE
                        </label>
                        {show(
                            Math.max(1, window.backendCache.stats.users_online),
                        )}
                    </div>
                    <div className="db_cell">
                        <label>
                            <Post /> POSTS
                        </label>
                        {show(stats.posts)}
                    </div>
                    <div className="db_cell">
                        <label>
                            <Comment /> COMMENTS
                        </label>
                        {show(stats.comments)}
                    </div>
                    <div className="db_cell">
                        <label>
                            <Box /> APP STATE
                        </label>
                        {sizeMb(
                            stats.state_size +
                                stats.buckets.reduce(
                                    (acc, [, e]) => acc + e,
                                    0,
                                ),
                        )}
                    </div>
                    <div className="db_cell">
                        <label>
                            <Treasury />{" "}
                            <IcpAccountLink
                                address={stats.account}
                                label={"TREASURY"}
                            />
                        </label>
                        <ICPAccountBalance
                            address={stats.account}
                            decimals={0}
                        />
                    </div>
                    <div className="db_cell">
                        <label>
                            <HourGlass /> DISTRIBUTION
                        </label>
                        <code className="xx_large_text">{`${hoursTillNext(
                            604800000000000,
                            stats.last_weekly_chores,
                        )}h`}</code>
                    </div>
                    <div className="db_cell">
                        <label>
                            <Credits /> CREDITS SUPPLY
                        </label>
                        {show(stats.credits)}
                    </div>
                    <div className="db_cell">
                        <label>
                            <Fire /> WEEK'S REVENUE
                        </label>
                        {show(
                            (Number(stats.burned_credits) /
                                config.credits_per_xdr) *
                                USD_PER_XDR,
                            "$",
                            "prefix",
                        )}
                    </div>
                    <div className="db_cell">
                        <label>
                            <CashCoin /> REWARDS PAID
                        </label>
                        {icpCode(stats.total_rewards_shared, 0)}
                    </div>
                    <div className="db_cell">
                        <label>
                            <Cash /> REVENUE PAID
                        </label>
                        {icpCode(stats.total_revenue_shared, 0)}
                    </div>
                </div>
            </div>
            <div className="spaced">
                <hr />
                <div className="text_centered">
                    <h2>
                        <Canisters classNameArg="right_half_spaced" /> CANISTERS
                    </h2>
                    <div className="dynamic_table">
                        <div className="db_cell">
                            <label>
                                <Canister />
                                <a
                                    className="left_half_spaced"
                                    href={`https://dashboard.internetcomputer.org/canister/${window.backendCache.stats.canister_id}`}
                                >
                                    MAIN
                                </a>
                            </label>
                            <div className="db_cell top_spaced bottom_spaced">
                                <label>
                                    <Box /> STATE
                                </label>{" "}
                                {sizeMb(stats.state_size)}
                            </div>
                            <div className="db_cell">
                                <label>
                                    <Credits /> CYCLES
                                </label>{" "}
                                {show(
                                    Number(stats.canister_cycle_balance) /
                                        10 ** 12,
                                    "T",
                                )}
                            </div>
                        </div>
                        {stats.buckets.map(([bucket_id, size], i) => (
                            <div key={bucket_id} className="db_cell">
                                <a
                                    href={`https://dashboard.internetcomputer.org/canister/${bucket_id}`}
                                >
                                    <StorageCanister classNameArg="right_half_spaced" />{" "}
                                    STORAGE {i}
                                </a>
                                <div className="db_cell top_spaced bottom_spaced">
                                    <label>
                                        <Box /> STATE
                                    </label>{" "}
                                    {sizeMb(size)}
                                </div>
                                <div className="db_cell">
                                    <label>
                                        <Credits /> CYCLES
                                    </label>{" "}
                                    <CycleBalance id={bucket_id} />
                                </div>
                            </div>
                        ))}
                        <div className="db_cell bottom_spaced">
                            <label>
                                <Gear /> LAST UPGRADE
                            </label>
                            <code>{timeAgo(stats.last_upgrade)}</code>
                        </div>
                        <div className="db_cell">
                            <label>
                                <Binary /> VERSION
                            </label>
                            <a className="xx_large_text" href="#/proposals">
                                {(stats.module_hash || "").slice(0, 8)}
                            </a>
                        </div>
                    </div>
                </div>
                <hr />
                <div>
                    <h2>ARBITERS</h2>
                    {userList(stats.arbiters)}
                </div>
                <hr />
                {logSelector}
                <hr />
                {logs
                    .filter((TABS[tab] || TABS[1])[1])
                    .map(({ timestamp, level, message }, i) => (
                        <React.Fragment key={i}>
                            {i > 0 && <hr />}
                            <Content
                                linksOnly={true}
                                classNameArg="logs"
                                value={`\`${shortDate(
                                    new Date(Number(timestamp) / 1000000),
                                )}\`: ${level2icon(level)} ${message}`}
                            />
                        </React.Fragment>
                    ))}
            </div>
        </>
    );
};

const shortDate = (date: Date) => {
    let options: any = {
        month: "short",
        day: "numeric",
        hour: "numeric",
        minute: "numeric",
        second: "numeric",
    };
    return new Intl.DateTimeFormat("default", options).format(date);
};

const level2icon = (level: string) => {
    switch (level) {
        case "INFO":
            return "";
        case "DEBUG":
        case "ARCHIVING":
            return "";
        case "WARN":
            return "⚠️";
        case "ERROR":
            return "🔴";
        case "CRITICAL":
            return "💥";
        default:
            return "❓";
    }
};

const sizeMb = (size: number | BigInt) => (
    <code className="xx_large_text">
        {Math.ceil(Number(size) / 1024 / 1024).toLocaleString()} MB
    </code>
);

const CycleBalance = ({ id }: { id: string }) => {
    // No number before the balance has arrived, and none for a read without an answer.
    const [cycles, setCycles] = React.useState<number | null>(null);
    React.useEffect(() => {
        window.api
            .query_raw(id, "balance", new ArrayBuffer(0))
            .then((response: any) => {
                if (response) setCycles(intFromBEBytes(response));
            });
    }, [id]);
    return (
        <code className="xx_large_text">
            {cycles == null ? "…" : show(cycles / 10 ** 12, "T")}
        </code>
    );
};
