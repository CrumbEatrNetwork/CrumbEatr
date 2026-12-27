import * as React from "react";
import {
    bigScreen,
    CopyToClipboard,
    HeadBar,
    Loading,
    timeAgo,
} from "./common";
import { Credits } from "./icons";
import { showError } from "./notice";

export const Invites = () => {
    const {
        name,
        min_credits_for_inviting,
        max_invites_per_week,
        invite_expiration_days,
        probation_days,
    } = window.backendCache.config;
    const [credits, setCredits] = React.useState(min_credits_for_inviting);
    const [invites, setInvites] = React.useState<
        [string, number, bigint | null][]
    >([]);
    const [busy, setBusy] = React.useState(false);

    const loadInvites = async () => {
        setInvites((await window.api.query("invites")) || []);
    };

    React.useEffect(() => {
        loadInvites();
    }, []);

    return (
        <>
            <HeadBar title="INVITES" shareLink="invites" />
            <div className="spaced">
                <h2>Create an invite</h2>
                <ul className="running_text">
                    <li>
                        You can invite new users to {name} by creating invites
                        for them.
                    </li>
                    <li>
                        Every invite contains at least{" "}
                        <code>{min_credits_for_inviting}</code> credits. They
                        are taken from your balance when you create the invite,
                        and the new user starts with them.
                    </li>
                    <li>
                        An invite can be used once within{" "}
                        <code>{invite_expiration_days}</code> days. If nobody
                        uses it, you get the credits back.
                    </li>
                    <li>
                        You can invite up to <code>{max_invites_per_week}</code>{" "}
                        people per week.
                    </li>
                    {probation_days > 0 && (
                        <li>
                            New accounts can't invite others during their first{" "}
                            <code>{probation_days}</code> days.
                        </li>
                    )}
                    <li>Invites are not cancelable.</li>
                </ul>
                <div className="vcentered">
                    <input
                        type="number"
                        value={credits}
                        className="max_width_col"
                        onChange={(event) =>
                            setCredits(parseInt(event.target.value))
                        }
                    />
                    {!busy && (
                        <button
                            className="vertically_spaced active"
                            onClick={async () => {
                                setBusy(true);
                                const result = await window.api.call<any>(
                                    "create_invite",
                                    credits,
                                );
                                if (!result || "Err" in result)
                                    showError(
                                        `Failed: ${result?.Err || "please try again"}`,
                                    );
                                else {
                                    await loadInvites();
                                    await window.reloadUser();
                                }
                                setBusy(false);
                            }}
                        >
                            CREATE
                        </button>
                    )}
                </div>
                {invites.length > 0 && <h3>Your invites</h3>}
                {busy && <Loading />}
                {!busy && invites.length > 0 && (
                    <table style={{ width: "100%" }}>
                        <thead>
                            <tr>
                                <th align="right">
                                    <Credits />
                                </th>
                                <th align="right">CODE</th>
                                <th align="right">EXPIRES</th>
                                <th align="right">URL</th>
                            </tr>
                        </thead>
                        <tbody>
                            {invites.map(([code, credits, expiration]) => (
                                <tr key={code}>
                                    <td align="right">
                                        <code>{credits}</code>
                                    </td>
                                    <td align="right">
                                        <CopyToClipboard
                                            value={code.toUpperCase()}
                                        />
                                    </td>
                                    <td align="right">
                                        {expiration
                                            ? timeAgo(expiration, true)
                                            : ""}
                                    </td>
                                    <td align="right">
                                        <CopyToClipboard
                                            value={`${location.protocol}//${location.host}/#/welcome/${code}`}
                                            displayMap={(url) =>
                                                bigScreen() ? url : "<too long>"
                                            }
                                        />
                                    </td>
                                </tr>
                            ))}
                        </tbody>
                    </table>
                )}
            </div>
        </>
    );
};
