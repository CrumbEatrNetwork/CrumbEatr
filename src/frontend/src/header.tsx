import * as React from "react";
import {
    Avatar,
    BurgerButton,
    currentRealm,
    IconToggleButton,
    openPage,
    RealmList,
    setCloseMenu,
    ToggleButton,
    USER_CHANGED,
    UserLink,
} from "./common";
import { LoginMasks, logout } from "./logins";
import {
    Bell,
    Gear,
    Journal,
    Logout,
    Realm,
    Save,
    Ticket,
    User,
} from "./icons";
import { RealmHeader } from "./realms";
import { STAGING_MODE } from "./env";
import { User as UserType } from "./types";
import { Wallet } from "./wallet";
import { Links } from "./landing";
// @ts-ignore
import logo from "../assets/logo.min.svg";

// A string of twelve lights hanging under the logo. The colors and the blinking are in style.css.
const holidayLights = (() => {
    const colors = ["r", "y", "g", "b"];
    const wire =
        "M1 1.5" +
        [0, 1, 2, 3, 4, 5]
            .map((i) => ` Q${12 + 22 * i} 7 ${23 + 22 * i} 1.5`)
            .join("");
    const bulbs = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]
        .map((i) => {
            const x = 6.5 + 11 * i;
            return (
                `<g class="bulb ${colors[i % 4]} p${i % 3}">` +
                `<circle class="halo" cx="${x}" cy="6.76" r="3.3"/>` +
                `<rect class="cap" x="${x - 0.75}" y="3.36" width="1.5" height="1.3" rx="0.3"/>` +
                `<ellipse class="glass" cx="${x}" cy="6.76" rx="1.65" ry="2.15"/>` +
                "</g>"
            );
        })
        .join("");
    return (
        '<svg class="holiday_lights" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 134 11" aria-hidden="true">' +
        `<path class="wire" d="${wire}"/>${bulbs}</svg>`
    );
})();

export const Header = ({
    subtle,
    route,
}: {
    subtle?: boolean;
    route: string;
}) => {
    const user = window.user;
    const [showLogins, setShowLogins] = React.useState(
        !user && location.href.includes("?join"),
    );
    const [showUserSection, toggleUserSection] = React.useState(false);
    const [showRealms, toggleRealms] = React.useState(false);
    const [showLinks, toggleLinks] = React.useState(false);
    const [messages, setMessages] = React.useState(0);

    const realm = currentRealm();

    const refreshMessageCounter = () => {
        const user = window.user;
        setMessages(
            user
                ? Object.values(user.notifications).filter(
                      ([_, status]) => !status,
                  ).length
                : 0,
        );
    };
    const closeAll = () => {
        toggleUserSection(false);
        toggleRealms(false);
        toggleLinks(false);
    };
    React.useEffect(closeAll, [route]);
    const menuOpen = showUserSection || showRealms || showLinks;
    React.useEffect(() => {
        if (!menuOpen) return;
        const followLink = (event: MouseEvent) => {
            const link = (event.target as Element | null)?.closest?.("a");
            if (
                !link?.hash ||
                link.target ||
                link.origin != location.origin ||
                link.pathname != location.pathname ||
                event.defaultPrevented ||
                event.button != 0 ||
                event.metaKey ||
                event.ctrlKey ||
                event.shiftKey ||
                event.altKey
            )
                return;
            event.preventDefault();
            openPage(link.href);
        };
        setCloseMenu(closeAll);
        document.addEventListener("click", followLink);
        return () => {
            setCloseMenu(null);
            document.removeEventListener("click", followLink);
        };
    }, [menuOpen]);
    React.useEffect(refreshMessageCounter, [user]);
    React.useEffect(() => {
        window.addEventListener(USER_CHANGED, refreshMessageCounter);
        return () =>
            window.removeEventListener(USER_CHANGED, refreshMessageCounter);
    }, []);

    return (
        <>
            {STAGING_MODE && (
                <div className="banner vertically_spaced">
                    This is the staging version of{" "}
                    <a
                        href={`https://${window.backendCache.config.domains?.[0]}`}
                    >
                        {window.backendCache.config.name}
                    </a>
                    !
                </div>
            )}
            <header className="spaced top_half_spaced vcentered">
                {!["/", "#/", "", "#/inbox"].includes(location.hash) && (
                    <span
                        className="clickable_color clickable right_half_spaced left_half_spaced"
                        onClick={() => history.back()}
                    >
                        &#9664;
                    </span>
                )}
                <a
                    href="#/home"
                    id="logo"
                    className="left_half_spaced"
                    data-testid="home-page-link"
                    // This has to be a part of the app: raw HTML from a server could contain scripts.
                    dangerouslySetInnerHTML={{ __html: logo + holidayLights }}
                ></a>
                <div className="vcentered max_width_col flex_ended top_bar_buttons">
                    {!subtle && (
                        <>
                            {user && (
                                <IconToggleButton
                                    title="Inbox"
                                    classNameArg={
                                        messages > 0 ? "with_count" : undefined
                                    }
                                    pressed={location.href.includes("inbox")}
                                    onClick={() => openPage("#/inbox")}
                                    icon={
                                        <>
                                            <Bell
                                                classNameArg={
                                                    messages > 0
                                                        ? "accent right_half_spaced"
                                                        : undefined
                                                }
                                            />
                                            {messages > 0 && messages}
                                        </>
                                    }
                                />
                            )}
                            {user && user.realms.length > 0 && !subtle && (
                                <IconToggleButton
                                    pressed={showRealms}
                                    onClick={() => {
                                        toggleRealms(!showRealms);
                                        toggleUserSection(false);
                                        toggleLinks(false);
                                    }}
                                    icon={<Realm />}
                                    testId="toggle-realms"
                                />
                            )}
                            {window.principalId && (
                                <IconToggleButton
                                    pressed={showUserSection}
                                    onClick={() => {
                                        toggleUserSection(!showUserSection);
                                        toggleRealms(false);
                                        toggleLinks(false);
                                    }}
                                    icon={<User />}
                                    testId="toggle-user-section"
                                />
                            )}
                            {user && (
                                <BurgerButton
                                    pressed={showLinks}
                                    onClick={() => {
                                        toggleRealms(false);
                                        toggleUserSection(false);
                                        toggleLinks(!showLinks);
                                    }}
                                    testId="toggle-links"
                                />
                            )}
                            {user && (
                                <button
                                    className={"active left_half_spaced"}
                                    onClick={() => openPage("#/new")}
                                >
                                    POST
                                </button>
                            )}
                            {!window.principalId && (
                                <ToggleButton
                                    classNameArg={
                                        showLogins ? undefined : "active"
                                    }
                                    toggler={() => setShowLogins(!showLogins)}
                                    currState={() => showLogins}
                                    onLabel="CLOSE"
                                    offLabel="CONNECT"
                                />
                            )}
                        </>
                    )}
                </div>
            </header>
            {showLogins && <LoginMasks />}
            {showUserSection && <UserSection user={user} />}
            {showLinks && <Links />}
            {showRealms && (
                <RealmList
                    classNameArg="top_spaced stands_out centered"
                    ids={user.realms}
                />
            )}
            {realm && <RealmHeader name={realm} />}
        </>
    );
};

const UserSection = ({ user }: { user: UserType }) => {
    return (
        <div className="bottom_spaced stands_out">
            <div className="column_container centered">
                {user && (
                    <>
                        <span className="xx_large_text">
                            <UserLink profile={true} id={user.id} />
                        </span>
                        <div className="text_centered top_half_spaced bottom_spaced">
                            <Avatar id={user.id} size="4em" />
                        </div>
                    </>
                )}

                <div className="row_container icon_bar top_half_spaced">
                    {user && (
                        <>
                            <a
                                title="JOURNAL"
                                className="icon_link"
                                href={`/#/journal/${user.name}`}
                            >
                                <Journal /> JOURNAL
                            </a>
                            <a
                                title="INVITES"
                                className="icon_link"
                                href="/#/invites"
                            >
                                <Ticket /> INVITES
                            </a>
                            <a
                                title="BOOKMARKS"
                                className="icon_link"
                                href={`/#/bookmarks`}
                            >
                                <Save /> BOOKMARKS
                            </a>
                            <a
                                title="SETTINGS"
                                className="icon_link"
                                href="/#/settings"
                            >
                                <Gear /> SETTINGS
                            </a>
                        </>
                    )}
                    <a
                        title="LOGOUT"
                        className="icon_link"
                        href=""
                        onClick={(event) => {
                            event.preventDefault();
                            logout();
                        }}
                    >
                        <Logout /> LOGOUT
                    </a>
                </div>
            </div>
            {user && <Wallet />}
        </div>
    );
};
