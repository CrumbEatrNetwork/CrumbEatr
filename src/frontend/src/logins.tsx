import * as React from "react";
import {
    ButtonWithLoading,
    HASH_ITERATIONS,
    ICP_LEDGER_ID,
    bigScreen,
    hash,
    hex,
    popUp,
} from "./common";
import { Infinity, Incognito, Ticket } from "./icons";
import {
    AuthClientStorage,
    IdbStorage,
    KEY_STORAGE_DELEGATION,
    KEY_STORAGE_KEY,
} from "@dfinity/auth-client";
import {
    DelegationChain,
    DelegationIdentity,
    ECDSAKeyIdentity,
    Ed25519KeyIdentity,
    isDelegationValid,
} from "@dfinity/identity";
import { II_URL, II_DERIVATION_URL, MAINNET_MODE, CANISTER_ID } from "./env";
import { ApiGenerator } from "./api";
import { showError, showImportant, showNote } from "./notice";
import {
    endPush,
    prepareSignIn,
    pushState,
    signInWithPush,
    wipePush,
} from "./push";

const isSecurePassword = (password: string): boolean =>
    /^(?=.*?[A-Z])(?=.*?[0-9])(?=.*?[!@#$%^&*()_+\-=[\]{};':"\\|,.<>/?]).{8,}$/.test(
        password,
    ) || !MAINNET_MODE;

// Password authentication method - only available in development
const passwordMethod = !MAINNET_MODE
    ? {
          icon: <Incognito />,
          label: "PASSWORD",
          description:
              "Only requires you to memorize one password (development only).",
          login: async (
              confirmationRequired?: boolean,
          ): Promise<JSX.Element> => (
              <SeedPhraseForm
                  classNameArg="spaced"
                  callback={async (password: string) => {
                      if (!password) return;
                      let seed = await hash(password, HASH_ITERATIONS);
                      let identity = Ed25519KeyIdentity.generate(seed);
                      const result = await migrateIfNeeded(password);
                      if (result) {
                          identity = result;
                      } else if (
                          !isSecurePassword(password) &&
                          !(await window.api.query("user", [
                              identity.getPrincipal().toString(),
                          ])) &&
                          !confirm(
                              "Your password is insecure and will eventually be guessed. " +
                                  "A secure password should contain at least 8 symbols such as " +
                                  "uppercase and lowercase letters, symbols and digits. " +
                                  "Do you want to continue with an insecure password?",
                          )
                      ) {
                          return;
                      }
                      let serializedIdentity = JSON.stringify(
                          identity.toJSON(),
                      );
                      localStorage.setItem("IDENTITY", serializedIdentity);
                      localStorage.setItem("SEED_PHRASE", "true");
                      location.reload();
                  }}
                  confirmationRequired={confirmationRequired}
              />
          ),
      }
    : null;

export const authMethods = [
    {
        icon: <Ticket />,
        label: "INVITE",
        description: "Enter here if you received an invite code",
        login: async () => {
            const code = prompt("Enter your invite code:")?.toLowerCase();
            // The prompt was closed, or nothing was entered.
            if (!code) return;
            if (!(await window.api.query("check_invite", code))) {
                showError("Invalid invite");
                return;
            }
            location.href = `#/welcome/${code}`;
            return <></>;
        },
    },
    {
        icon: <Infinity />,
        label: "INTERNET IDENTITY",
        description: "Enter with Internet Identity — your decentralized key",
        login: (confirmationRequired?: boolean) => {
            if (
                (location.href.includes(".raw") ||
                    location.href.includes("share.")) &&
                confirm(
                    "You're using the uncertified insecure frontend. Do you want to be re-routed to the certified one?",
                )
            ) {
                location.href = location.href.replace(".raw", "");
                return null;
            }
            // A device that had notifications on renews them with the same visit to Internet
            // Identity. Not for somebody who is joining.
            if (!confirmationRequired && signInWithPush(storeLogin))
                return null;
            window.authClient.login({
                onSuccess: () => location.reload(),
                identityProvider: II_URL,
                maxTimeToLive: BigInt(30 * 24 * 3600000000000),
                derivationOrigin: II_DERIVATION_URL,
            });
            return null;
        },
    },
    ...(passwordMethod ? [passwordMethod] : []),
];

// All tabs share the stored login. It consists of a key and the delegation that was created for it.
// Every tab without a login creates its own key, but only the last one stays in the storage. Hence, a
// tab has to store its key again if someone signs in: no other key works with the new delegation.
export const loginStorage = (): AuthClientStorage => {
    const storage = new IdbStorage();
    let key: any = null;
    tabLogin = {
        key: () => key,
        get: async (name) => {
            const value = await storage.get<any>(name);
            if (name == KEY_STORAGE_KEY) key = value;
            return value;
        },
        set: async (name, value) => {
            if (name == KEY_STORAGE_KEY) key = value;
            if (name == KEY_STORAGE_DELEGATION && key)
                await storage.set(KEY_STORAGE_KEY, key);
            await storage.set<any>(name, value);
        },
        remove: (name) => storage.remove(name),
    };
    return tabLogin;
};

// This tab's stored login, for a sign-in that arrives together with the one for notifications
// (push.ts) and not through the sign-in library's own window.
let tabLogin: (AuthClientStorage & { key: () => any }) | null = null;

// The public key of this tab's login key, the way Internet Identity takes it.
const loginKey = async (): Promise<Uint8Array | null> => {
    const pair = tabLogin?.key();
    if (!pair || typeof pair != "object") return null;
    const identity = await ECDSAKeyIdentity.fromKeyPair(pair);
    return new Uint8Array(identity.getPublicKey().toDer());
};

// Keeps a sign-in that Internet Identity made for this tab's login key, the way the sign-in
// library keeps its own. It is read the way that library will read it, and only kept when it is
// for this tab's key and still runs. The page is loaded again after it, as after every sign-in.
const storeLogin = async (login: unknown) => {
    const key = await loginKey();
    const chain = DelegationChain.fromJSON(JSON.stringify(login));
    const last = chain.delegations[chain.delegations.length - 1];
    const made = last ? new Uint8Array(last.delegation.pubkey) : null;
    if (
        !tabLogin ||
        !key ||
        !made ||
        made.length != key.length ||
        !made.every((byte, i) => byte == key[i]) ||
        !isDelegationValid(chain)
    )
        throw new Error("That sign-in could not be used. Please try again.");
    await tabLogin.set(KEY_STORAGE_DELEGATION, JSON.stringify(chain.toJSON()));
};

// Called while somebody without a sign-in looks at the app.
export const prepareLogin = () => prepareSignIn(loginKey);

// This value changes on every logout, so that all other open tabs notice it.
const LAST_LOGOUT_KEY = "LAST_LOGOUT";

export const logout = async () => {
    // Notifications on this device end with the sign-in. Nothing here may hold up the sign-out.
    if (pushState())
        await Promise.race([
            endPush().catch(() => undefined),
            new Promise((resolve) => setTimeout(resolve, 8000)),
        ]);
    // Whatever became of that, the sign-in for notifications does not stay on this device.
    await wipePush();
    // The password login of the development mode
    localStorage.removeItem("IDENTITY");
    try {
        await window.authClient.logout();
    } finally {
        // The other tabs reload as soon as they notice this, so the login has to be deleted already.
        localStorage.clear();
        localStorage.setItem(LAST_LOGOUT_KEY, Date.now().toString());
        location.href = "/";
    }
};

const getDelegations = () => {
    const identity = window.authClient.getIdentity() as DelegationIdentity;
    return identity.getDelegation ? identity.getDelegation().delegations : [];
};

// Makes sure that no tab stays signed in after the login has expired or after a logout in another
// tab. It's enough to reload the page: expired and deleted logins are not used anymore.
export const watchSession = () => {
    const lastLogout = localStorage.getItem(LAST_LOGOUT_KEY);
    const expired = () =>
        getDelegations().some(
            ({ delegation }) =>
                Number(delegation.expiration / BigInt(1000000)) <= Date.now(),
        );
    const check = () => {
        if (localStorage.getItem(LAST_LOGOUT_KEY) != lastLogout || expired())
            location.reload();
    };
    setInterval(check, 60000);
    window.addEventListener("storage", check);
    // Timers are paused while the tab is in the background.
    window.addEventListener("pageshow", check);
    document.addEventListener("visibilitychange", check);
};

// Returns the key that Internet Identity uses for this user. The canister needs it to make sure that
// new users have signed in with Internet Identity.
export const getPublicKey = () => {
    if (getDelegations().length == 0) return "";
    const identity = window.authClient.getIdentity() as DelegationIdentity;
    return hex(Array.from(new Uint8Array(identity.getPublicKey().toDer())));
};

export const LoginMasks = ({
    confirmationRequired,
}: {
    confirmationRequired?: boolean;
}) => {
    const [mask, setMask] = React.useState<JSX.Element>();
    React.useEffect(() => {
        prepareLogin();
    }, []);
    if (mask) return mask;
    const inviteMode = confirmationRequired;
    const methods = inviteMode ? authMethods.slice(1) : authMethods;
    return (
        <div
            className={`vertically_spaced text_centered ${
                bigScreen() ? "" : "column_container"
            }`}
        >
            {methods.map((method, i) => (
                <div key={i} className="column_container stands_out">
                    <button
                        className="large_text active left_half_spaced right_half_spaced"
                        onClick={async () => {
                            let mask = await method.login(confirmationRequired);
                            if (mask) setMask(mask);
                        }}
                    >
                        {method.icon} {`${method.label}`}
                    </button>
                    <label className="top_spaced">{method.description}</label>
                </div>
            ))}
        </div>
    );
};

export const SeedPhraseForm = ({
    callback,
    confirmationRequired,
    classNameArg,
}: {
    callback: (arg: string) => Promise<void>;
    confirmationRequired?: boolean;
    classNameArg?: string;
}) => {
    const [value, setValue] = React.useState("");
    const [confirmedValue, setConfirmedValue] = React.useState("");
    const field = React.useRef<HTMLInputElement>();
    React.useEffect(() => {
        let current = field.current;
        current?.focus();
    }, []);
    return (
        <div
            className={`${classNameArg} ${
                confirmationRequired ? "column_container" : "row_container"
            } vertically_spaced`}
        >
            <input
                ref={field as unknown as any}
                onChange={(e) => setValue(e.target.value)}
                onKeyPress={async (e) => {
                    if (!confirmationRequired && e.charCode == 13) {
                        let button = document.getElementById("login-button");
                        button?.click();
                    }
                }}
                className="max_width_col"
                type="password"
                placeholder="Enter your password..."
            />
            {confirmationRequired && (
                <input
                    onChange={(e) => setConfirmedValue(e.target.value)}
                    className="max_width_col top_spaced bottom_spaced"
                    type="password"
                    placeholder="Repeat your password..."
                />
            )}
            <ButtonWithLoading
                id="login-button"
                classNameArg="active"
                onClick={async () => {
                    if (confirmationRequired && value != confirmedValue) {
                        showNote("Passwords do not match.");
                        return;
                    }
                    await callback(value);
                }}
                label="JOIN"
            />
        </div>
    );
};

// Migrates users by asking for a new password, hashing it with many iterations
// and then calling a corresponding canister function using the old principal.
const migrateIfNeeded = async (password: string) => {
    const oldSeed = await hash(password, 1);
    const oldId = Ed25519KeyIdentity.generate(oldSeed);
    const oldPrincipal = oldId.getPrincipal().toString();
    if (!(await window.api.query("user", [oldPrincipal])))
        // no user exists, so no migration is needed
        return null;
    if (
        !confirm(
            "Please note that the password login has been significantly improved. " +
                "You are still using the old method, and your account will now be migrated. " +
                "The only noticeable side-effect for you will be that your principal will change. " +
                "Please refrain from using the old principal anymore.",
        )
    )
        return oldId;
    const accountBalance = await window.api.account_balance(ICP_LEDGER_ID, {
        owner: oldId.getPrincipal(),
    });
    if (accountBalance > 0) {
        await showImportant(
            "Your ICP balance is not empty. Please withdraw all funds before migrating.",
            "note",
        );
        return oldId;
    }
    let newPassword = await popUp<string>(<MigrationPasswordMask />);
    if (!newPassword) return oldId;
    let seed = await hash(newPassword, HASH_ITERATIONS);
    let identity = Ed25519KeyIdentity.generate(seed);
    await ApiGenerator(MAINNET_MODE, CANISTER_ID, oldId).call(
        "migrate",
        identity.getPrincipal().toString(),
    );
    return identity;
};

const MigrationPasswordMask = ({
    popUpCallback,
}: {
    popUpCallback?: (arg: any) => void;
}) => {
    const [password1, setPassword1] = React.useState("");
    const [password2, setPassword2] = React.useState("");
    return (
        <div className="column_container stands_out">
            <p>
                Please specify a new secure password. A secure password should
                contain at least 8 symbols such as uppercase and lowercase
                letters, symbols and digits. Please use the password manager or
                write down your password on paper and store securely. If you
                forget your password, your account will be lost.{" "}
                <strong>There is no password recovery.</strong>
            </p>
            <input
                value={password1}
                onChange={(e) => setPassword1(e.target.value)}
                className="max_width_col"
                type="password"
                placeholder="Enter your password..."
            />
            <input
                value={password2}
                onChange={(e) => setPassword2(e.target.value)}
                className="max_width_col top_spaced bottom_spaced"
                type="password"
                placeholder="Repeat your password..."
            />
            <button
                className="max_width_col active fat"
                onClick={() => {
                    if (password1 != password2)
                        showNote("Passwords don't match!");
                    else if (popUpCallback) popUpCallback(password1);
                }}
            >
                CONTINUE
            </button>
        </div>
    );
};
