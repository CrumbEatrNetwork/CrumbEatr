import * as React from "react";
import {
    ButtonWithLoading,
    HeadBar,
    HOLD_MS,
    avatarUrl,
    isHoldTime,
    saveSettings,
} from "./common";
import { cropSquareToJpeg, loadFile } from "./form";
import { User, UserFilter } from "./types";
import { getPublicKey } from "./logins";
import {
    setTheme,
    CUSTOM_THEME_MIN_TOKENS,
    applyTheme,
    newYearColors,
} from "./theme";
import { Theme } from "./types";
import { showError, showImportant } from "./notice";
import { PushSettings } from "./push_settings";

export const Settings = ({ invite }: { invite?: string }) => {
    const user = window.user;
    const [name, setName] = React.useState("");
    const [about, setAbout] = React.useState("");
    const [settings, setSettings] = React.useState<{ [name: string]: string }>(
        {},
    );
    // The settings as they were when the form opened or was saved: only what differs is sent.
    const known = React.useRef<{ [name: string]: string }>({});
    const [label, setLabel] = React.useState(null);
    const [timer, setTimer] = React.useState<any>();
    const [uiRefresh, setUIRefresh] = React.useState(false);
    const [governance, setGovernance] = React.useState("true");
    const [showPostsInRealms, setShowPostsInRealms] = React.useState("true");
    const [userFilter, setUserFilter] = React.useState<UserFilter>({
        safe: false,
        age_days: 0,
        balance: 0,
        num_followers: 0,
        downvotes: 0,
    });
    const [customTheme, setCustomTheme] = React.useState<Theme | undefined>();
    const [customThemeError, setCustomThemeError] = React.useState<string>("");
    // Bumped after an avatar change to bust the browser cache of the /avatar/{id} redirect.
    const [avatarBust, setAvatarBust] = React.useState(0);

    const hasCustomThemeBalance = (): boolean => {
        if (!window.user) return false;
        const tokenBase = Math.pow(
            10,
            window.backendCache?.config?.token_decimals || 2,
        );
        return (
            window.user.balance + window.user.cold_balance >=
            CUSTOM_THEME_MIN_TOKENS * tokenBase
        );
    };

    const updateData = (user: User) => {
        if (!user) return;
        setName(user.name);
        setAbout(user.about);
        setSettings(user.settings);
        known.current = { ...user.settings };
        setGovernance(user.governance.toString());
        setShowPostsInRealms(user.show_posts_in_realms.toString());
        setUserFilter(user.filters.noise);
        if (user.settings.custom_theme) {
            try {
                setCustomTheme(JSON.parse(user.settings.custom_theme));
            } catch (e) {}
        }
    };

    // Only when the form opens: the account is read again from time to time, and that must not
    // wipe what is being typed.
    // Nor what was typed for an account that this form has just created.
    const created = React.useRef(false);
    const renamed = React.useRef("");
    React.useEffect(() => {
        if (!created.current) updateData(user);
    }, [user?.id]);

    const setSetting = (key: string, e: any) => {
        const newSettings: { [name: string]: string } = {};
        Object.keys(settings).forEach((k) => (newSettings[k] = settings[k]));
        newSettings[key] = e.target.value;
        setSettings(newSettings);
        if (["theme", "columns"].includes(key)) setUIRefresh(true);
        return newSettings[key];
    };

    const namePicker = (event: any) => {
        clearTimeout(timer);
        const name = event.target.value;
        if (name)
            setTimer(
                setTimeout(
                    () =>
                        window.api
                            .query<any>("validate_username", name)
                            .then((result) =>
                                setLabel(
                                    "Err" in result ? result.Err : "free!",
                                ),
                            ),
                    300,
                ),
            );
        setName(name);
    };

    const submit = async () => {
        // A second try after a half finished one: what went through isn't asked for again.
        if (!user && !created.current) {
            let response = await window.api.call<any>(
                "create_user",
                name,
                invite || "",
                getPublicKey(),
            );
            if (!response || "Err" in response) {
                await showImportant(
                    response?.Err ||
                        "Couldn't create the account, please try again",
                );
                return;
            }
            created.current = true;
        }
        const nameChange = user && user.name != name && renamed.current != name;
        if (nameChange) {
            if (
                !confirm(
                    `A name change incurs costs of ${window.backendCache.config.name_change_cost} credits. ` +
                        `Moreover, the old name will still route to your profile. ` +
                        `Do you want to continue?`,
                )
            )
                return;
        }
        const edited = { ...settings };
        if (settings.theme === "custom" && customTheme) {
            edited.custom_theme = JSON.stringify(customTheme);
        }
        const changes: { [name: string]: string | undefined } = {};
        Object.entries(edited).forEach(([name, value]) => {
            if (known.current[name] !== value) changes[name] = value;
        });
        // An emptied or unreadable time isn't kept: the usual one counts then.
        const typedTime = edited.tap_and_hold;
        const noTime = "tap_and_hold" in changes && !isHoldTime(typedTime);
        if (noTime) {
            changes.tap_and_hold = undefined;
            delete edited.tap_and_hold;
        }
        const responses = await Promise.all([
            window.api.call<any>(
                "update_user",
                nameChange ? name : "",
                about,
                userFilter,
                governance == "true",
                showPostsInRealms == "true",
            ),
            // A new account has no older settings to keep. It isn't read before the page loads
            // again below, or the app would look ready for a moment.
            user
                ? saveSettings(changes)
                : window.api.call<any>("update_user_settings", edited),
        ]);
        if (nameChange && responses[0] && !("Err" in responses[0]))
            renamed.current = name;
        for (let i in responses) {
            const response = responses[i];
            if ("Err" in response) {
                showError(response.Err);
                return;
            }
        }
        known.current = edited;
        // Everything else stays as it is in the form: something may have been typed meanwhile.
        setSettings((now) => {
            const next = { ...now };
            if (noTime && now.tap_and_hold === typedTime)
                delete next.tap_and_hold;
            if (edited.custom_theme) next.custom_theme = edited.custom_theme;
            return next;
        });
        if (!user || nameChange) location.href = "/";
        else if (uiRefresh) {
            await window.reloadUser();
            window.uiInitialized = false;
            window.setUI();
            updateData(window.user);
        }
        await window.reloadUser();
    };

    return (
        <>
            <HeadBar title="SETTINGS" shareLink="settings" />
            <div className="spaced column_container">
                <div className="bottom_half_spaced">
                    User name <span className="accent">[required]</span>
                    <code className="left_spaced">{label}</code>
                </div>
                <input
                    type="text"
                    value={name}
                    className="bottom_spaced"
                    placeholder="alphanumeric"
                    onChange={namePicker}
                />
                <div className="bottom_half_spaced">About you</div>
                <input
                    placeholder="tell us what we should know about you"
                    className="bottom_spaced text_field"
                    type="text"
                    value={about}
                    onChange={(event) => setAbout(event.target.value)}
                />
                {user && (
                    <>
                        <div className="bottom_half_spaced">
                            Profile picture
                        </div>
                        <div className="row_container bottom_spaced vcentered">
                            <img
                                className="avatar large"
                                src={
                                    avatarUrl(user.id) +
                                    (avatarBust ? `?v=${avatarBust}` : "")
                                }
                                alt=""
                            />
                            <div
                                className="left_spaced column_container"
                                style={{ minWidth: 0 }}
                            >
                                <input
                                    type="file"
                                    accept=".png, .jpg, .jpeg, .gif, image/*"
                                    className="bottom_half_spaced"
                                    onChange={async (ev) => {
                                        const field = ev.target;
                                        const file = field.files?.[0];
                                        if (!file) return;
                                        try {
                                            // A file that can't be loaded was reported already.
                                            const content = await loadFile(
                                                file,
                                            ).catch(() => null);
                                            if (!content) return;
                                            const bytes =
                                                await cropSquareToJpeg(
                                                    content,
                                                ).catch(() => null);
                                            if (!bytes) {
                                                showError(
                                                    "This file can't be read as a picture.",
                                                );
                                                return;
                                            }
                                            const result: any =
                                                await window.api.set_avatar(
                                                    bytes,
                                                );
                                            if (result && "Err" in result) {
                                                showError(result.Err);
                                                return;
                                            }
                                            await window.reloadUser();
                                            setAvatarBust(Date.now());
                                        } finally {
                                            // The same file can be chosen again.
                                            field.value = "";
                                        }
                                    }}
                                />
                                {user.avatar && (
                                    <ButtonWithLoading
                                        label="REMOVE"
                                        onClick={async () => {
                                            const result: any =
                                                await window.api.remove_avatar();
                                            if (result && "Err" in result) {
                                                showError(result.Err);
                                                return;
                                            }
                                            await window.reloadUser();
                                            setAvatarBust(Date.now());
                                        }}
                                    />
                                )}
                            </div>
                        </div>
                        <div className="bottom_half_spaced">
                            Participate in governance
                        </div>
                        <select
                            value={governance}
                            className="bottom_spaced"
                            onChange={(event) =>
                                setGovernance(event.target.value)
                            }
                        >
                            <option value="true">YES</option>
                            <option value="false">NO</option>
                        </select>
                        <div className="bottom_half_spaced">
                            Your OpenChat User Id
                        </div>
                        <input
                            placeholder="Your Canister Id"
                            className="bottom_spaced"
                            type="text"
                            value={settings.open_chat}
                            onChange={(event) => setSetting("open_chat", event)}
                        />
                        <div className="bottom_half_spaced">
                            Reaction tap-and-hold delay (smaller is faster)
                        </div>
                        <input
                            className="bottom_spaced"
                            type="text"
                            inputMode="numeric"
                            value={settings.tap_and_hold ?? HOLD_MS}
                            onChange={(event) =>
                                setSetting("tap_and_hold", event)
                            }
                        />
                    </>
                )}
                <div className="bottom_half_spaced">Color theme</div>
                <select
                    value={settings.theme}
                    className="bottom_spaced"
                    onChange={(event) => {
                        const themeName = event.target.value;
                        if (themeName === "custom") {
                            if (!hasCustomThemeBalance()) {
                                setCustomThemeError(
                                    `Custom theme requires at least ${CUSTOM_THEME_MIN_TOKENS} ${window.backendCache.config.token_symbol} tokens`,
                                );
                                return;
                            }
                            setCustomThemeError("");
                            if (!customTheme) {
                                setCustomTheme({
                                    text: "#EDF0EF",
                                    background: "#000000",
                                    code: "#FFFFFF",
                                    clickable: "#FF6B47",
                                    accent: "#75FBA5",
                                });
                            }
                        } else {
                            setCustomThemeError("");
                        }
                        const name = setSetting("theme", event);
                        setTheme(name);
                    }}
                >
                    <option value="black">BLACK</option>
                    <option value="calm">CALM</option>
                    <option value="classic">CLASSIC</option>
                    <option value="dark">DARK</option>
                    <option value="light">LIGHT</option>
                    <option value="midnight">MIDNIGHT</option>
                    <option value="custom">CUSTOM</option>
                </select>
                {newYearColors() && (
                    <div className="bottom_spaced">
                        Everyone sees the New Year colors until January 2. Your
                        own theme comes back by itself.
                    </div>
                )}
                {customThemeError && (
                    <div
                        className="banner vertically_spaced"
                        style={{ color: "red" }}
                    >
                        {customThemeError}
                    </div>
                )}
                {settings.theme === "custom" &&
                    hasCustomThemeBalance() &&
                    customTheme && (
                        <div className="dynamic_table vertically_spaced">
                            {(
                                [
                                    "text",
                                    "background",
                                    "code",
                                    "clickable",
                                    "accent",
                                ] as const
                            ).map((key) => (
                                <div className="db_cell" key={key}>
                                    {key.toUpperCase()}
                                    <input
                                        type="color"
                                        value={customTheme[key] || "#000000"}
                                        onChange={(ev) =>
                                            setCustomTheme({
                                                ...customTheme,
                                                [key]: ev.target.value,
                                            })
                                        }
                                    />
                                </div>
                            ))}
                            <div className="db_cell">
                                X EMBEDS
                                <div
                                    className="vcentered top_half_spaced"
                                    style={{ marginLeft: "-0.7em" }}
                                >
                                    <button
                                        className={
                                            settings.x_embed_theme !== "light"
                                                ? "active"
                                                : "unselected"
                                        }
                                        style={{ transform: "skew(-10deg)" }}
                                        onClick={() =>
                                            setSetting("x_embed_theme", {
                                                target: { value: "dark" },
                                            })
                                        }
                                    >
                                        DARK
                                    </button>
                                    <button
                                        className={
                                            settings.x_embed_theme === "light"
                                                ? "active"
                                                : "unselected"
                                        }
                                        style={{ transform: "skew(-10deg)" }}
                                        onClick={() =>
                                            setSetting("x_embed_theme", {
                                                target: { value: "light" },
                                            })
                                        }
                                    >
                                        LIGHT
                                    </button>
                                </div>
                            </div>
                        </div>
                    )}
                {settings.theme === "custom" &&
                    hasCustomThemeBalance() &&
                    customTheme && (
                        <button
                            className="active top_half_spaced"
                            style={{ marginBottom: "2em" }}
                            onClick={() => applyTheme(customTheme)}
                        >
                            PREVIEW
                        </button>
                    )}
                {user && (
                    <>
                        <div className="bottom_half_spaced">
                            Override realm color themes
                        </div>
                        <select
                            value={settings.overrideRealmColors || "false"}
                            className="bottom_spaced"
                            onChange={(event) =>
                                setSetting("overrideRealmColors", event)
                            }
                        >
                            <option value="true">YES</option>
                            <option value="false">NO</option>
                        </select>
                        <div className="bottom_half_spaced">
                            Multi-column layout on landing page
                        </div>
                        <select
                            value={settings.columns}
                            className="bottom_spaced"
                            onChange={(event) => setSetting("columns", event)}
                        >
                            <option value="on">ON</option>
                            <option value="off">OFF</option>
                        </select>
                        <h3>Noise filter</h3>
                        <div className="stands_out running_text">
                            <p>The noise filters define:</p>
                            <ul>
                                <li>
                                    actions of which users can trigger a
                                    notification in your inbox,
                                </li>
                                <li>
                                    posts of which users will appear in all tabs
                                    on your landing page.
                                </li>
                            </ul>
                        </div>
                        <br />
                        <div className="column_container bottom_spaced">
                            <div className="vcentered">
                                <input
                                    type="checkbox"
                                    checked={userFilter.safe}
                                    onChange={() => {
                                        userFilter.safe = !userFilter.safe;
                                        setUserFilter({ ...userFilter });
                                    }}
                                    id="own_theme"
                                />
                                <label
                                    className="left_half_spaced"
                                    htmlFor="own_theme"
                                >
                                    Non-controversial users (without negative
                                    rewards or recently confirmed reports)
                                </label>
                            </div>
                        </div>
                        <div className="column_container bottom_spaced">
                            <div className="bottom_half_spaced">
                                Minimal{" "}
                                {window.backendCache.config.token_symbol}{" "}
                                balance:
                            </div>
                            <input
                                type="number"
                                min="0"
                                value={userFilter.balance}
                                onChange={(e) => {
                                    userFilter.balance = Number(e.target.value);
                                    setUserFilter({ ...userFilter });
                                }}
                                id="own_theme"
                            />
                        </div>
                        <div className="column_container bottom_spaced">
                            <div className="bottom_half_spaced">
                                Minimal account age (days):
                            </div>
                            <input
                                type="number"
                                min="0"
                                value={userFilter.age_days}
                                onChange={(e) => {
                                    userFilter.age_days = Number(
                                        e.target.value,
                                    );
                                    setUserFilter({ ...userFilter });
                                }}
                                id="own_theme"
                            />
                        </div>
                        <div className="column_container bottom_spaced">
                            <div className="bottom_half_spaced">
                                Minimal number of followers:
                            </div>
                            <input
                                type="number"
                                min="0"
                                value={userFilter.num_followers}
                                onChange={(e) => {
                                    userFilter.num_followers = Number(
                                        e.target.value,
                                    );
                                    setUserFilter({ ...userFilter });
                                }}
                                id="own_theme"
                            />
                        </div>
                        <div className="column_container bottom_spaced">
                            <div className="bottom_half_spaced">
                                Maximal number of downvotes in the last{" "}
                                {
                                    window.backendCache.config
                                        .downvote_counting_period_days
                                }{" "}
                                days:
                            </div>
                            <input
                                type="number"
                                min="0"
                                value={userFilter.downvotes}
                                onChange={(e) => {
                                    userFilter.downvotes = Number(
                                        e.target.value,
                                    );
                                    setUserFilter({ ...userFilter });
                                }}
                                id="own_theme"
                            />
                        </div>
                        <div className="bottom_half_spaced">
                            Show posts from followed people posted in realms you
                            are not a member of:
                        </div>
                        <select
                            value={showPostsInRealms}
                            className="bottom_spaced"
                            onChange={(event) =>
                                setShowPostsInRealms(event.target.value)
                            }
                        >
                            <option value="true">YES</option>
                            <option value="false">NO</option>
                        </select>
                        {!invite && <PushSettings />}
                    </>
                )}
                <div className="sticky_bottom column_container">
                    <ButtonWithLoading
                        classNameArg="active"
                        onClick={submit}
                        label="SAVE"
                    />
                </div>
            </div>
        </>
    );
};
