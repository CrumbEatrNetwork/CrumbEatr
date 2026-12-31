import * as React from "react";
import { loadFile } from "./form";
import {
    BurgerButton,
    ButtonWithLoading,
    commaSeparated,
    noiseControlBanner,
    HeadBar,
    Loading,
    LoadFailed,
    realmColors,
    RealmSpan,
    ToggleButton,
    UserLink,
    userList,
    switchCall,
} from "./common";
import { Content } from "./content";
import { Close } from "./icons";
import { getTheme, parseTheme, setRealmUI } from "./theme";
import { Realm, Theme, UserId } from "./types";
import { showError, showNote } from "./notice";

// Writes a list of people as names. Whoever this page has no name for is written as a number,
// "#123", so that nobody disappears from the list.
const writePeople = (ids: UserId[], names: { [id: UserId]: string }) =>
    ids.map((id) => names[id] || `#${id}`).join(", ");

// Reads a list of people. A number is only taken for somebody who is in the stored list or has a
// name here. What can't be read is returned as well: it has to be solved before anything is saved.
const readPeople = (
    input: string,
    names: { [id: UserId]: string },
    stored: UserId[],
) => {
    const byName = new Map<string, UserId>();
    Object.keys(names).forEach((id) =>
        byName.set(names[parseInt(id)].toLowerCase(), parseInt(id)),
    );
    const ids: UserId[] = [];
    const unknown: string[] = [];
    input.split(",").forEach((entry) => {
        const word = entry.replace("@", "").trim();
        if (!word) return;
        let id = byName.get(word.toLowerCase());
        if (id == undefined && /^#\d+$/.test(word)) {
            const number = parseInt(word.slice(1));
            if (number in names || stored.includes(number)) id = number;
        }
        if (id == undefined) unknown.push(word);
        else if (!ids.includes(id)) ids.push(id);
    });
    return { ids, unknown };
};

// The names this page knows. The member's own name is always among them, also right after joining,
// when the list of all names wasn't read again yet.
const knownNames = (): { [id: UserId]: string } => ({
    ...window.backendCache.users,
    [window.user.id]: window.user.name,
});

export const RealmForm = ({ existingName }: { existingName?: string }) => {
    const editing = !!existingName;
    const userId = window.user.id;
    const { realm_cost } = window.backendCache.config;

    const [theme, setTheme] = React.useState<Theme>();
    const [name, setName] = React.useState("");
    const [realm, setRealm] = React.useState<Realm>({
        cleanup_penalty: 0,
        controllers: [userId],
        description: "",
        filter: {
            age_days: 0,
            safe: false,
            balance: 0,
            num_followers: 0,
            downvotes: 0,
        },
        label_color: "#ffffff",
        logo: "",
        num_members: 0,
        num_posts: 0,
        theme: "",
        whitelist: [],
        last_setting_update: 0,
        last_update: 0,
        revenue: 0,
        created: 0,
        posts: [],
        adult_content: false,
    });
    const [controllersString, setControllersString] = React.useState(
        writePeople([userId], knownNames()),
    );
    const [whitelistString, setWhitelistString] = React.useState("");
    // The people of the realm as it is stored, and the entries of both lists that couldn't be read.
    const [stored, setStored] = React.useState<UserId[]>([]);
    const [unknownControllers, setUnknownControllers] = React.useState<
        string[]
    >([]);
    const [unknownWhitelist, setUnknownWhitelist] = React.useState<string[]>(
        [],
    );
    const [loadFailed, setLoadFailed] = React.useState(false);

    const loadRealm = async () => {
        let result =
            (await window.api.query<Realm[]>("realms", [existingName])) || [];
        const realm: Realm = result[0];
        // Without the stored realm the form would show an empty one, and SAVE would store that.
        setLoadFailed(!realm);
        if (!realm) return;
        const people = [...realm.controllers, ...realm.whitelist];
        // Somebody new: the names are read once more.
        if (people.some((id) => !(id in knownNames())))
            await window.reloadCache();
        const names = knownNames();
        if (existingName) setName(existingName);
        setRealm(realm);
        setTheme(parseTheme(realm.theme));
        setStored(people);
        setWhitelistString(writePeople(realm.whitelist, names));
        setControllersString(writePeople(realm.controllers, names));
        setUnknownControllers([]);
        setUnknownWhitelist([]);
    };
    // Reads both lists again, with the names as they are now.
    const readLists = (controllersInput: string, whitelistInput: string) => {
        const names = knownNames();
        const controllers = readPeople(controllersInput, names, stored);
        const whitelist = readPeople(whitelistInput, names, stored);
        setControllersString(controllersInput);
        setWhitelistString(whitelistInput);
        setUnknownControllers(controllers.unknown);
        setUnknownWhitelist(whitelist.unknown);
        setRealm((realm) => ({
            ...realm,
            controllers: controllers.ids,
            whitelist: whitelist.ids,
        }));
    };
    // What stands in the two fields right now, for a read that comes back later.
    const lists = React.useRef({ controllersString, whitelistString });
    lists.current = { controllersString, whitelistString };
    const notFound = (unknown: string[]) =>
        unknown.length > 0 && (
            <div className="top_half_spaced" data-testid="not-found">
                Not found: <b>{unknown.join(", ")}</b>. The realm can't be saved
                before this is corrected.{" "}
                <a
                    href="#"
                    onClick={async (event) => {
                        event.preventDefault();
                        await window.reloadCache();
                        readLists(
                            lists.current.controllersString,
                            lists.current.whitelistString,
                        );
                    }}
                >
                    CHECK AGAIN
                </a>
            </div>
        );
    React.useEffect(() => {
        if (editing) loadRealm();
    }, []);
    const {
        logo,
        description,
        controllers,
        whitelist,
        filter,
        label_color,
        cleanup_penalty,
        adult_content,
    } = realm;

    const valid =
        name &&
        description &&
        controllers.length > 0 &&
        unknownControllers.length == 0 &&
        unknownWhitelist.length == 0;
    if (loadFailed)
        return <LoadFailed what="this realm's settings" retry={loadRealm} />;
    return (
        <div className="spaced">
            <h2 className="vcentered">
                {logo && (
                    <img
                        alt="Logo"
                        className="right_spaced"
                        style={{ maxWidth: "70px" }}
                        src={`data:image/png;base64, ${logo}`}
                    />
                )}
                <span className="max_width_col">
                    {editing ? "Edit realm " + name : "Create a realm"}
                </span>
            </h2>
            <div className="column_container">
                {editing && (
                    <div className="column_container bottom_spaced">
                        <div className="bottom_half_spaced">
                            Logo (
                            {`${
                                window.backendCache.config.max_realm_logo_len /
                                1024
                            }`}
                            KB MAX, resize{" "}
                            <a href="https://imageresizer.com">here</a>)
                        </div>
                        <input
                            type="file"
                            onChange={async (ev: any) => {
                                const file = (ev.dataTransfer || ev.target)
                                    .files[0];
                                const content = new Uint8Array(
                                    await loadFile(file),
                                );
                                const actualSize = content.byteLength,
                                    expectedSize =
                                        window.backendCache.config
                                            .max_realm_logo_len;
                                if (
                                    content.byteLength >
                                    window.backendCache.config
                                        .max_realm_logo_len
                                ) {
                                    showNote(
                                        `Logo size must be below ${Math.ceil(
                                            expectedSize / 1024,
                                        )}KB, while yours has ${Math.ceil(
                                            actualSize / 1024,
                                        )}KB.`,
                                    );
                                    return;
                                }
                                realm.logo = btoa(
                                    String.fromCharCode.apply(
                                        null,
                                        new Uint8Array(
                                            content,
                                        ) as unknown as number[],
                                    ),
                                );
                                setRealm({ ...realm });
                            }}
                        />
                    </div>
                )}
                {!editing && (
                    <div className="column_container bottom_spaced">
                        <div className="bottom_half_spaced">
                            REALM NAME
                            {name.length >
                                window.backendCache.config.max_realm_name && (
                                <span>
                                    &nbsp;[⚠️ MUST BE{" "}
                                    {window.backendCache.config.max_realm_name}{" "}
                                    CHARACTERS OR LESS!]
                                </span>
                            )}
                        </div>
                        <input
                            placeholder="alphanumeric"
                            type="text"
                            value={name}
                            onChange={(event) => {
                                const name = event.target.value.toUpperCase();
                                setName(name);
                            }}
                        />
                    </div>
                )}
                <div className="bottom_spaced" style={{ position: "relative" }}>
                    Label Color
                    <br />
                    <input
                        type="color"
                        value={label_color}
                        onChange={(ev) => {
                            realm.label_color = ev.target.value;
                            setRealm({ ...realm });
                        }}
                    />
                    <RealmSpan
                        classNameArg="realm_tag"
                        col={label_color}
                        name={name}
                    />
                </div>
                <div className="column_container bottom_spaced">
                    <div className="bottom_half_spaced">Description</div>
                    <textarea
                        data-testid="realm-textarea"
                        rows={10}
                        value={description}
                        onChange={(event) => {
                            realm.description = event.target.value;
                            setRealm({ ...realm });
                        }}
                    ></textarea>
                </div>
                <div className="framed bottom_spaced">
                    <Content
                        value={description}
                        preview={true}
                        classNameArg="bottom_spaced"
                    />
                </div>
                <div className="column_container bottom_spaced">
                    <div className="bottom_half_spaced">Adult content</div>
                    <select
                        value={adult_content.toString()}
                        className="bottom_spaced"
                        onChange={(e) => {
                            realm.adult_content = e.target.value == "true";
                            setRealm({ ...realm });
                        }}
                    >
                        <option value="true">YES</option>
                        <option value="false">NO</option>
                    </select>
                </div>
                <div className="column_container bottom_spaced">
                    <div className="bottom_half_spaced">
                        Realm clean-up penalty (credits)
                    </div>
                    <input
                        type="number"
                        min="0"
                        value={cleanup_penalty || ""}
                        placeholder="0"
                        onChange={(e) => {
                            const val = e.target.value;
                            realm.cleanup_penalty =
                                val === "" ? 0 : Number(val);
                            setRealm({ ...realm });
                        }}
                        id="own_theme"
                    />
                </div>
                <div className="column_container bottom_spaced">
                    <div className="bottom_half_spaced">
                        Realm controllers (comma-separated)
                    </div>
                    <input
                        type="text"
                        value={controllersString}
                        data-testid="realm-controllers"
                        onChange={(event) =>
                            readLists(event.target.value, whitelistString)
                        }
                    />
                    {notFound(unknownControllers)}
                    {controllers.length > 0 && (
                        <div className="column_container bottom_spaced">
                            <div className="bottom_half_spaced">
                                Recognized users: {userList(controllers)}
                            </div>
                        </div>
                    )}
                </div>
                <hr />
                <h2>Realm contributor settings</h2>
                <div className="column_container bottom_spaced">
                    <div className="bottom_half_spaced">
                        Only white listed users (comma-separated)
                    </div>
                    <input
                        type="text"
                        value={whitelistString}
                        data-testid="realm-whitelist"
                        onChange={(event) =>
                            readLists(controllersString, event.target.value)
                        }
                    />
                    {notFound(unknownWhitelist)}
                    {whitelist.length > 0 && (
                        <div className="column_container bottom_spaced">
                            <div className="bottom_half_spaced">
                                Recognized users: {userList(whitelist)}
                            </div>
                        </div>
                    )}
                </div>

                {whitelist.length == 0 && (
                    <>
                        <div className="column_container bottom_spaced">
                            <div className="vcentered">
                                <input
                                    type="checkbox"
                                    checked={filter.safe}
                                    onChange={() => {
                                        realm.filter.safe = !filter.safe;
                                        setRealm({ ...realm });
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
                                value={filter.balance || ""}
                                placeholder="0"
                                onChange={(e) => {
                                    const val = e.target.value;
                                    realm.filter.balance =
                                        val === "" ? 0 : Number(val);
                                    setRealm({ ...realm });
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
                                value={filter.age_days || ""}
                                placeholder="0"
                                onChange={(e) => {
                                    const val = e.target.value;
                                    realm.filter.age_days =
                                        val === "" ? 0 : Number(val);
                                    setRealm({ ...realm });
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
                                value={filter.num_followers || ""}
                                placeholder="0"
                                onChange={(e) => {
                                    const val = e.target.value;
                                    realm.filter.num_followers =
                                        val === "" ? 0 : Number(val);
                                    setRealm({ ...realm });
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
                                value={realm.filter.downvotes || ""}
                                placeholder="0"
                                onChange={(e) => {
                                    const val = e.target.value;
                                    realm.filter.downvotes =
                                        val === "" ? 0 : Number(val);
                                    setRealm({ ...realm });
                                }}
                                id="own_theme"
                            />
                        </div>
                    </>
                )}
                <hr />

                <h2>Color Theme</h2>
                <div className="vcentered">
                    <input
                        type="checkbox"
                        checked={!!theme}
                        onChange={() =>
                            setTheme(theme ? undefined : getTheme("classic"))
                        }
                        id="own_theme"
                    />
                    <label className="left_half_spaced" htmlFor="own_theme">
                        Use own theme
                    </label>
                </div>
                {theme && (
                    <div className="dynamic_table vertically_spaced">
                        <div className="db_cell">
                            TEXT
                            <input
                                type="color"
                                value={theme.text}
                                onChange={(ev) =>
                                    setTheme({
                                        ...theme,
                                        text: ev.target.value,
                                    })
                                }
                            />
                        </div>
                        <div className="db_cell">
                            BACKGROUND
                            <input
                                type="color"
                                value={theme.background}
                                onChange={(ev) =>
                                    setTheme({
                                        ...theme,
                                        background: ev.target.value,
                                    })
                                }
                            />
                        </div>
                        <div className="db_cell">
                            CODE & DIGITS
                            <input
                                type="color"
                                value={theme.code}
                                onChange={(ev) =>
                                    setTheme({
                                        ...theme,
                                        code: ev.target.value,
                                    })
                                }
                            />
                        </div>
                        <div className="db_cell">
                            LINK
                            <input
                                type="color"
                                value={theme.clickable}
                                onChange={(ev) =>
                                    setTheme({
                                        ...theme,
                                        clickable: ev.target.value,
                                    })
                                }
                            />
                        </div>
                        <div className="db_cell">
                            ACCENT
                            <input
                                type="color"
                                value={theme.accent}
                                onChange={(ev: any) =>
                                    setTheme({
                                        ...theme,
                                        accent: ev.target.value,
                                    })
                                }
                            />
                        </div>
                    </div>
                )}

                <ButtonWithLoading
                    classNameArg={`top_spaced ${valid ? "active" : "inactive"}`}
                    onClick={async () => {
                        const unknown = [
                            ...unknownControllers,
                            ...unknownWhitelist,
                        ];
                        if (unknown.length > 0)
                            showNote(
                                `Not found: ${unknown.join(", ")}. Please correct the lists of people first.`,
                            );
                        if (!valid) return;
                        if (!editing && window.user.cycles < realm_cost) {
                            showNote(
                                `Creating a realm costs ${realm_cost.toLocaleString()} credits. You have ${window.user.cycles.toLocaleString()}.`,
                            );
                            return;
                        }
                        realm.theme = JSON.stringify(theme) || "";
                        const response = await window.api.call<any>(
                            editing ? "edit_realm" : "create_realm",
                            name,
                            realm,
                        );
                        if ("Err" in response) {
                            showError(response.Err);
                            return;
                        }
                        if (!editing) {
                            await window.api.call(
                                "toggle_realm_membership",
                                name,
                            );
                        }
                        await Promise.all([
                            window.reloadCache(),
                            window.reloadUser(),
                        ]);
                        if (!editing) {
                            location.href = `#/realm/${name}`;
                        }
                        setRealmUI(name);
                    }}
                    label={
                        editing
                            ? "SAVE"
                            : `CREATE (${realm_cost.toLocaleString()} CREDITS)`
                    }
                />
            </div>
        </div>
    );
};

export const RealmHeader = ({ name }: { name: string }) => {
    const [realm, setRealm] = React.useState<Realm>();
    const [notFound, setNotFound] = React.useState(false);
    const [showInfo, toggleInfo] = React.useState(false);

    const loadRealm = async () => {
        setNotFound(false);
        let result = await window.api.query<Realm[]>("realms", [name]);
        setRealm(result?.[0]);
        // An answer without the realm means there is no such realm.
        setNotFound(!!result && result.length == 0);
    };

    React.useEffect(() => {
        loadRealm();
        toggleInfo(false);
    }, [name]);

    // The page below says that there is no such realm, see `Landing`.
    if (notFound) return null;
    if (!realm) return <Loading />;

    const colors = realmColors(name);
    const user = window.user;
    // The settings of the DAO realm are fixed and its controllers are the arbiters.
    const editable =
        user &&
        realm.controllers.includes(user.id) &&
        name != window.backendCache.config.dao_realm;
    return (
        <>
            <HeadBar
                title={
                    <div
                        className="vcentered max_width_col clickable"
                        onClick={() => (location.href = `#/realm/${name}`)}
                    >
                        {realm && realm.logo && (
                            <img
                                alt="Logo"
                                className="right_half_spaced"
                                style={{ maxWidth: "40px" }}
                                src={`data:image/png;base64, ${realm.logo}`}
                            />
                        )}
                        {name}
                    </div>
                }
                shareLink={`realm/${name.toLowerCase()}`}
                shareTitle={`Realm ${name} on ${window.backendCache.config.name}`}
                styleArg={colors}
                content={
                    <>
                        <ButtonWithLoading
                            styleArg={colors}
                            testId="realm-close-button"
                            title="Close the realm"
                            onClick={async () => {
                                window.realm = "";
                                location.href = "/#/home";
                            }}
                            label={<Close styleArg={{ fill: colors.color }} />}
                        />
                        <BurgerButton
                            styleArg={colors}
                            onClick={() => toggleInfo(!showInfo)}
                            pressed={showInfo}
                            testId="realm-burger-button"
                        />
                    </>
                }
            />
            {showInfo && (
                <div className="stands_out">
                    <Content value={realm.description} />
                    Post eviction penalty: <code>{realm.cleanup_penalty}</code>
                    <hr />
                    <Restrictions realm={realm} />
                    <code>{realm.num_posts}</code> posts,{" "}
                    <code>{realm.num_members}</code> members, controlled by:{" "}
                    {userList(realm.controllers)}
                    {user && (
                        <div className="row_container top_spaced flex_ended">
                            {editable && (
                                <button
                                    className="right_half_spaced"
                                    onClick={() => {
                                        location.href = `/#/realm/${name}/edit`;
                                        toggleInfo(false);
                                    }}
                                >
                                    EDIT
                                </button>
                            )}
                            <ToggleButton
                                offLabel="MUTE"
                                onLabel="UNMUTE"
                                classNameArg="right_half_spaced"
                                currState={() =>
                                    user.filters.realms.includes(name)
                                }
                                toggler={() =>
                                    switchCall("toggle_filter", "realm", name)
                                }
                            />
                            {!user.realms.includes(name) && (
                                <ButtonWithLoading
                                    label="JOIN"
                                    classNameArg="active"
                                    onClick={async () => {
                                        if (
                                            !confirm(
                                                `By joining the realm ${name} you confirm that you understand its description ` +
                                                    `and agree with all terms and conditions mentioned there. ` +
                                                    `Any rule violation can lead to a moderation by arbiters or ` +
                                                    `to realm controllers moving the post out of the realm which incurs ` +
                                                    `a penalty of ${realm.cleanup_penalty} credits and reward points.`,
                                            )
                                        )
                                            return;
                                        return window.api
                                            .call(
                                                "toggle_realm_membership",
                                                name,
                                            )
                                            .then(window.reloadUser)
                                            .then(loadRealm);
                                    }}
                                />
                            )}
                            {user.realms.includes(name) && (
                                <ButtonWithLoading
                                    classNameArg="active"
                                    label="LEAVE"
                                    onClick={async () =>
                                        window.api
                                            .call(
                                                "toggle_realm_membership",
                                                name,
                                            )
                                            .then(window.reloadUser)
                                            .then(loadRealm)
                                    }
                                />
                            )}
                        </div>
                    )}
                </div>
            )}
        </>
    );
};

export const Realms = () => {
    const [realms, setRealms] = React.useState<[string, Realm][]>([]);
    const [page, setPage] = React.useState(0);
    const [filter, setFilter] = React.useState("");
    const [order, setOrder] = React.useState("popularity");
    const [noMoreData, setNoMoreData] = React.useState(false);
    const [loading, setLoading] = React.useState(false);
    // The newest request counts: an answer to an earlier one is dropped.
    const request = React.useRef(0);
    const timer = React.useRef<any>(null);
    const opened = React.useRef(false);
    const orderNow = React.useRef(order);
    orderNow.current = order;
    const loadRealms = async (filter: string, page: number) => {
        const id = ++request.current;
        const data =
            (filter
                ? await window.api.query<any>("realm_search", filter)
                : await window.api.query<any>(
                      "all_realms",
                      orderNow.current,
                      page,
                  )) || [];
        if (id != request.current) return;
        // A search answers with all it found, the list comes in pages.
        setNoMoreData(!!filter || data.length == 0);
        setRealms((shown) => (filter || page == 0 ? data : shown.concat(data)));
        setLoading(false);
    };

    React.useEffect(() => {
        loadRealms(filter, page);
    }, [page, order]);

    React.useEffect(() => {
        // Nothing was typed yet when the page opens.
        if (!opened.current) {
            opened.current = true;
            return;
        }
        setLoading(true);
        clearTimeout(timer.current);
        // One request, once the typing pauses. Without a search word the list starts from its
        // first page again.
        timer.current = setTimeout(() => {
            if (!filter && page != 0) setPage(0);
            else loadRealms(filter, 0);
        }, 500);
        return () => clearTimeout(timer.current);
    }, [filter]);

    const user = window.user;
    const unset = ({ filter, whitelist }: Realm) =>
        whitelist.length == 0 &&
        !filter.safe &&
        filter.downvotes == 0 &&
        filter.age_days == 0 &&
        filter.balance == 0 &&
        filter.num_followers == 0;
    return (
        <>
            <HeadBar
                title="REALMS"
                shareLink="realms"
                content={
                    user && (
                        <button
                            className="active"
                            onClick={() => (location.href = "/#/realms/create")}
                        >
                            CREATE
                        </button>
                    )
                }
            />
            <div className="spaced row_container bottom_spaced">
                <input
                    id="search_field"
                    className="right_half_spaced max_width_col"
                    type="search"
                    placeholder={`Search realms...`}
                    value={filter}
                    onChange={(e: any) =>
                        setFilter(e.target.value.toLowerCase())
                    }
                />
                <select
                    className="small_text"
                    value={order}
                    onChange={(e: any) => {
                        setOrder(e.target.value);
                        setPage(0);
                    }}
                >
                    <option value="popularity">POPULARITY</option>
                    <option value="activity">LAST UPDATE</option>
                    <option value="name">NAME</option>
                </select>
            </div>
            <div>
                {loading && <Loading />}
                {realms
                    .filter(
                        ([name, { description }]) =>
                            !filter ||
                            (
                                name.toLowerCase() + description.toLowerCase()
                            ).includes(filter),
                    )
                    .map(([name, realm]) => {
                        return (
                            <div
                                key={name}
                                onClick={(event) => {
                                    // A link inside the card leads where it says.
                                    if (
                                        (event.target as HTMLElement).closest(
                                            "a",
                                        )
                                    )
                                        return;
                                    location.href = `#/realm/${name}`;
                                }}
                                className="stands_out clickable"
                                style={{ position: "relative" }}
                            >
                                <h3 className="vcentered">
                                    {realm.logo && (
                                        <img
                                            alt="Logo"
                                            className="right_spaced"
                                            style={{ maxWidth: "70px" }}
                                            src={`data:image/png;base64, ${realm.logo}`}
                                        />
                                    )}
                                    <div className="row_container max_width_col">
                                        <div className="max_width_col">
                                            {name}
                                        </div>
                                        {user && user.realms.includes(name) && (
                                            <span
                                                className="padded_rounded vcentered small_text left_half_spaced"
                                                style={{
                                                    background: "green",
                                                    color: "#55ff55",
                                                    border: "1px solid #55ff55",
                                                }}
                                            >
                                                JOINED
                                            </span>
                                        )}
                                        {unset(realm) && (
                                            <span
                                                className="padded_rounded vcentered small_text left_half_spaced"
                                                style={{
                                                    background:
                                                        "rgb(120, 85, 10)",
                                                    color: "orange",
                                                    border: "1px solid orange",
                                                }}
                                            >
                                                UNRESTRICTED
                                            </span>
                                        )}
                                    </div>
                                </h3>
                                <Content
                                    value={realm.description.split("\n")[0]}
                                    classNameArg="bottom_spaced"
                                />
                                Post eviction penalty:{" "}
                                <code>{realm.cleanup_penalty}</code>
                                <hr />
                                <Restrictions realm={realm} />
                                <>
                                    <code>{realm.num_posts}</code> posts,{" "}
                                    <code>{realm.num_members}</code> members,
                                    controlled by: {userList(realm.controllers)}
                                </>
                            </div>
                        );
                    })}
            </div>
            {!noMoreData && !filter && (
                <div style={{ display: "flex", justifyContent: "center" }}>
                    <ButtonWithLoading
                        classNameArg="active"
                        onClick={async () => setPage(page + 1)}
                        label="MORE"
                    />
                </div>
            )}
        </>
    );
};

const Restrictions = ({ realm }: { realm: Realm }) => {
    const restrictions = [];
    const { age_days, safe, balance, num_followers, downvotes } = realm.filter;
    if (safe)
        restrictions.push(
            <>Users without negative rewards or recently confirmed reports.</>,
        );
    if (num_followers > 0)
        restrictions.push(<>Minimal number of followers: {num_followers}</>);
    if (age_days > 0) restrictions.push(<>Minimal account age: {age_days}</>);
    if (balance > 0)
        restrictions.push(
            <>
                Minimal {window.backendCache.config.token_symbol} balance:{" "}
                {balance}
            </>,
        );
    if (downvotes > 0)
        restrictions.push(
            <>
                Maximal number of downvotes in the last{" "}
                {window.backendCache.config.downvote_counting_period_days} days:{" "}
                {downvotes}
            </>,
        );
    if (realm.whitelist.length > 0)
        restrictions.push(
            <>
                Whitelisted users:{" "}
                {commaSeparated(
                    realm.whitelist.map((id) => <UserLink id={id} />),
                )}
            </>,
        );
    if (restrictions.length == 0) return null;
    return (
        <>
            {" "}
            <h3>Realm access restrictions</h3>
            <ul className="running_text">
                {restrictions.map((line, i) => (
                    <li key={i}>{line}</li>
                ))}
            </ul>
            {noiseControlBanner("realm", realm.filter, window.user)}
            <hr />
        </>
    );
};
