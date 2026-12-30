import * as React from "react";
import { ButtonWithLoading } from "./common";
import { showDone, showError } from "./notice";
import {
    PushAddon,
    PushStatus,
    allowPush,
    endPush,
    loadAddon,
    pushSender,
    pushState,
    reportPush,
} from "./push";

// The part of the settings that switches notifications on this device on and off. Switching on
// takes two taps, because a browser lets each tap ask for one thing only: first Internet Identity,
// then the device itself.
export const PushSettings = () => {
    const [addon, setAddon] = React.useState<PushAddon>();
    const [status, setStatus] = React.useState<PushStatus>();
    const [failed, setFailed] = React.useState(false);
    // Signed in with a password or a seed phrase: there is no Internet Identity account to notify.
    const withoutII = !!localStorage.getItem("IDENTITY");

    const refresh = async (loaded = addon) => {
        if (!loaded) return;
        try {
            setStatus(await loaded.status());
        } catch (_) {
            setFailed(true);
        }
    };

    React.useEffect(() => {
        if (!pushSender() || withoutII) return;
        loadAddon().then(
            (loaded) => {
                setAddon(loaded);
                refresh(loaded);
            },
            () => setFailed(true),
        );
    }, []);

    if (!pushSender()) return null;

    const state = pushState();
    const mine = !!status && status.account == window.principalId && !!state;
    const allowed = mine && !!status?.allowed;
    const on = allowed && status?.device == "subscribed";
    const run = (work: () => Promise<unknown>, done?: string) => async () => {
        try {
            await work();
            if (done) showDone(done);
        } catch (error: any) {
            showError(error?.message || error);
        }
        await refresh();
        reportPush("settings");
    };

    let body;
    if (withoutII)
        body = (
            <p>
                Notifications on a device need a sign-in with Internet Identity.
            </p>
        );
    else if (failed)
        body = <p>Notifications can't be reached right now. Try later.</p>;
    else if (!addon || !status) body = <p>Checking this device…</p>;
    else if (status.mustInstall)
        body = (
            <p>
                On an iPhone or iPad, add the app to the Home Screen first
                (Share, then "Add to Home Screen") and open it from there.
            </p>
        );
    else if (status.oldIcon)
        body = (
            <p>
                This Home Screen icon is from before notifications existed.
                Remove it, add the app to the Home Screen again and open it from
                there.
            </p>
        );
    else if (!status.canPush)
        body = <p>This browser can't show notifications.</p>;
    else if (on)
        body = (
            <>
                {status.elsewhere && (
                    <>
                        <p>
                            Internet Identity may show a second copy through its
                            own app on this device.
                        </p>
                        <ButtonWithLoading
                            classNameArg="bottom_half_spaced"
                            label="ONLY IN THIS APP"
                            onClick={run(() => addon.onlyHere())}
                        />
                    </>
                )}
                <div className="row_container vcentered">
                    <ButtonWithLoading
                        testId="push-off"
                        label="TURN OFF"
                        onClick={run(
                            () => endPush(),
                            "Notifications are off on this device.",
                        )}
                    />
                    <span
                        className="left_spaced accent"
                        data-testid="push-state"
                    >
                        On for this device
                    </span>
                </div>
            </>
        );
    else if (status.permission == "denied")
        body = (
            <p>
                This device blocks notifications for the app. Allow them in the
                device's settings, then come back here.
            </p>
        );
    else
        body = (
            <>
                <p data-testid={allowed ? "push-state" : undefined}>
                    {allowed
                        ? "Step 2 of 2: allow notifications on this device."
                        : "Switching on takes two taps: first Internet Identity, then this device."}
                </p>
                {allowed ? (
                    <ButtonWithLoading
                        classNameArg="active"
                        testId="push-device"
                        label="FINISH ON THIS DEVICE"
                        onClick={run(async () => {
                            const permission = await addon.subscribe();
                            if (permission != "granted")
                                throw new Error(
                                    "The device did not allow notifications for the app.",
                                );
                        }, "Notifications are on for this device.")}
                    />
                ) : (
                    <ButtonWithLoading
                        classNameArg="active"
                        testId="push-allow"
                        label="TURN ON"
                        onClick={run(() => allowPush(addon))}
                    />
                )}
            </>
        );

    return (
        <>
            <h3>Notifications</h3>
            <div
                className="stands_out running_text bottom_spaced"
                data-testid="push-settings"
            >
                <p>
                    Get a notification on this device when someone replies to
                    you, mentions you or follows you. Your blocks and filters
                    apply, as in the inbox.
                </p>
                {body}
            </div>
        </>
    );
};
