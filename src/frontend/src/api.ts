import { Principal } from "@dfinity/principal";
import { HttpAgent, HttpAgentOptions, Identity, polling } from "@dfinity/agent";
import { IDL, JsonValue } from "@dfinity/candid";
import { CANISTER_ID } from "./env";
import { ICP_DEFAULT_FEE, ICP_LEDGER_ID } from "./common";
import {
    IcrcLedgerCanister,
    IcrcTransferError,
    IcrcAccount,
} from "@dfinity/ledger-icrc";

export type Backend = {
    query: <T>(
        methodName: string,
        arg0?: unknown,
        arg1?: unknown,
        arg2?: unknown,
        arg3?: unknown,
        arg4?: unknown,
    ) => Promise<T | null>;

    // Like `query`, but tells the two kinds of "nothing" apart: without an answer the result is
    // null, and an answer comes with its value, which can be null itself.
    read: <T>(
        methodName: string,
        arg0?: unknown,
        arg1?: unknown,
        arg2?: unknown,
        arg3?: unknown,
        arg4?: unknown,
    ) => Promise<{ value: T | null } | null>;

    query_raw: (
        canisterId: string,
        methodName: string,
        arg: ArrayBuffer,
    ) => Promise<ArrayBuffer | null>;

    call: <T>(
        methodName: string,
        arg0?: unknown,
        arg1?: unknown,
        arg2?: unknown,
        arg3?: unknown,
        arg4?: unknown,
        arg5?: unknown,
        arg6?: unknown,
        arg7?: unknown,
        arg8?: unknown,
    ) => Promise<T | null>;

    set_emergency_release: (blob: Uint8Array) => Promise<JsonValue | null>;

    expect_cold_wallet: (wallet: Principal) => Promise<JsonValue | null>;

    unlink_cold_wallet: () => Promise<JsonValue | null>;

    propose_release: (
        text: string,
        commit: string,
        blob: Uint8Array,
    ) => Promise<JsonValue | null>;

    add_post: (
        text: string,
        blobs: [string, Uint8Array][],
        parent: number[],
        realm: string[],
        extension: Uint8Array[],
    ) => Promise<JsonValue | null>;

    add_post_data: (
        text: string,
        realm: string[],
        extension: Uint8Array[],
    ) => Promise<JsonValue | null>;

    add_post_blob: (id: string, blob: Uint8Array) => Promise<JsonValue | null>;

    set_avatar: (blob: Uint8Array) => Promise<JsonValue | null>;

    remove_avatar: () => Promise<JsonValue | null>;

    commit_post: () => Promise<JsonValue | null>;

    edit_post: (
        id: number,
        text: string,
        blobs: [string, Uint8Array][],
        patch: string,
        realm: string[],
    ) => Promise<JsonValue | null>;

    icp_account_balance: (address: string) => Promise<BigInt>;

    account_balance: (
        token: Principal,
        account: IcrcAccount,
    ) => Promise<bigint>;

    icp_transfer: (
        account: string,
        e8s: number | bigint,
        createdAt?: bigint,
    ) => Promise<JsonValue>;

    icrc_transfer: (
        token: Principal,
        recipient: Principal,
        amount: number | bigint,
        fee: number | bigint,
        createdAt?: bigint,
    ) => Promise<IcrcTransferResult>;
};

// The result of a token transfer. `error` is the ledger's name for its refusal, `InsufficientFunds`
// for example. It is empty if no answer came back from the ledger: then nobody knows whether the
// transfer was made.
export type IcrcTransferResult =
    | { sent: true }
    | { sent: false; error: string; message: string };

// The refusals of the ICP ledger's `transfer`, with their names.
const IcpTokens = IDL.Record({ e8s: IDL.Nat64 });
const IcpTransferError = IDL.Variant({
    BadFee: IDL.Record({ expected_fee: IcpTokens }),
    InsufficientFunds: IDL.Record({ balance: IcpTokens }),
    TxTooOld: IDL.Record({ allowed_window_nanos: IDL.Nat64 }),
    TxCreatedInFuture: IDL.Null,
    TxDuplicate: IDL.Record({ duplicate_of: IDL.Nat64 }),
});

// If we get no answer, the call could still have been executed.
export const UNCLEAR_RESULT =
    "there was no answer, please reload the page and check the result before you try again";

export const ApiGenerator = (
    mainnetMode: boolean,
    defaultCanisterId: string,
    identity?: Identity,
): Backend => {
    let defaultPrincipal = Principal.fromText(defaultCanisterId);
    // The key of a local network is not known in advance, so all requests have to wait for it.
    const options: HttpAgentOptions = {
        identity,
        shouldFetchRootKey: !mainnetMode,
    };
    if (mainnetMode) {
        options.host = `https://${CANISTER_ID}.ic0.app`;
    } else {
        /*
         * Determine the port of the local replica.
         *
         * Priority order:
         *   1.  DFX_PORT environment variable injected at runtime (e.g. `DFX_PORT=8080 npm start`)
         *   2.  window.location.port when running in the browser
         *   3.  fall back to 8080 (dfx default when networks.json binds 8080)
         */
        const port =
            (typeof process !== "undefined" && process.env.DFX_PORT) ||
            (typeof window !== "undefined" && window.location.port) ||
            "8080";
        options.host = `http://127.0.0.1:${port}`;
    }
    const agent = new HttpAgent(options);

    const query_raw = async (
        canisterId = defaultCanisterId,
        methodName: string,
        arg = new ArrayBuffer(0),
    ): Promise<ArrayBuffer | null> => {
        try {
            let response = await agent.query(
                canisterId,
                { methodName, arg },
                identity,
            );
            if (response.status != "replied") {
                console.error(response);
                return null;
            }
            return response.reply.arg;
        } catch (error) {
            console.error(error);
            return null;
        }
    };

    const query = async <T>(
        methodName: string,
        arg0?: unknown,
        arg1?: unknown,
        arg2?: unknown,
        arg3?: unknown,
        arg4?: unknown,
    ): Promise<T | null> => {
        let effParams = getEffParams([arg0, arg1, arg2, arg3, arg4]);
        const arg = new TextEncoder().encode(JSON.stringify(effParams))
            .buffer as ArrayBuffer;

        const response = await query_raw(undefined, methodName, arg);
        if (!response) {
            return null;
        }
        return JSON.parse(new TextDecoder().decode(response));
    };

    const read = async <T>(
        methodName: string,
        arg0?: unknown,
        arg1?: unknown,
        arg2?: unknown,
        arg3?: unknown,
        arg4?: unknown,
    ): Promise<{ value: T | null } | null> => {
        let effParams = getEffParams([arg0, arg1, arg2, arg3, arg4]);
        const arg = new TextEncoder().encode(JSON.stringify(effParams))
            .buffer as ArrayBuffer;
        const response = await query_raw(undefined, methodName, arg);
        if (!response) return null;
        return { value: JSON.parse(new TextDecoder().decode(response)) };
    };

    const call_raw = async (
        canisterId = defaultPrincipal,
        methodName: string,
        arg: ArrayBuffer,
    ): Promise<ArrayBuffer | { Err: string }> => {
        try {
            let { response, requestId } = await agent.call(
                canisterId,
                { methodName, arg },
                identity,
            );
            // The canister didn't accept the call, so there won't be any result.
            if (response.body && "reject_code" in response.body) {
                console.error(response);
                return {
                    Err: "the request was rejected, please check your input and reload the page",
                };
            }
            const pollResult = await polling.pollForResponse(
                agent,
                canisterId,
                requestId,
                polling.defaultStrategy(),
            );
            return pollResult.reply;
        } catch (error) {
            console.error(error);
            return { Err: UNCLEAR_RESULT };
        }
    };

    const call = async <T>(
        methodName: string,
        arg0?: unknown,
        arg1?: unknown,
        arg2?: unknown,
        arg3?: unknown,
        arg4?: unknown,
        arg5?: unknown,
        arg6?: unknown,
        arg7?: unknown,
        arg8?: unknown,
    ): Promise<T | null> => {
        const effParams = getEffParams([
            arg0,
            arg1,
            arg2,
            arg3,
            arg4,
            arg5,
            arg6,
            arg7,
            arg8,
        ]);
        const response = await call_raw(
            undefined,
            methodName,
            new TextEncoder().encode(JSON.stringify(effParams))
                .buffer as ArrayBuffer,
        );
        if ("Err" in response) {
            return response as T;
        }
        if (!response.byteLength) {
            return null;
        }
        return JSON.parse(Buffer.from(response).toString("utf8"));
    };

    return {
        query,
        read,
        query_raw,
        call,

        set_emergency_release: async (
            blob: Uint8Array,
        ): Promise<JsonValue | null> => {
            const arg = IDL.encode([IDL.Vec(IDL.Nat8)], [blob]);
            const response = await call_raw(
                undefined,
                "set_emergency_release",
                arg,
            );
            if ("Err" in response) {
                return response;
            }
            return IDL.decode([], response)[0];
        },

        expect_cold_wallet: async (
            wallet: Principal,
        ): Promise<JsonValue | null> => {
            const arg = IDL.encode([IDL.Principal], [wallet]);
            const response = await call_raw(
                undefined,
                "expect_cold_wallet",
                arg,
            );
            if ("Err" in response) {
                return response;
            }
            return IDL.decode(
                [IDL.Variant({ Ok: IDL.Null, Err: IDL.Text })],
                response,
            )[0];
        },

        unlink_cold_wallet: async (): Promise<JsonValue | null> => {
            const arg = IDL.encode([], []);
            let response = await call_raw(undefined, "unlink_cold_wallet", arg);
            if ("Err" in response) {
                return response;
            }
            return IDL.decode(
                [IDL.Variant({ Ok: IDL.Null, Err: IDL.Text })],
                response,
            )[0];
        },

        propose_release: async (
            text: string,
            commit: string,
            blob: Uint8Array,
        ): Promise<JsonValue | null> => {
            const arg = IDL.encode(
                [IDL.Text, IDL.Text, IDL.Vec(IDL.Nat8)],
                [text, commit, blob],
            );
            const response = await call_raw(undefined, "propose_release", arg);
            if ("Err" in response) {
                return response;
            }
            return IDL.decode(
                [IDL.Variant({ Ok: IDL.Nat32, Err: IDL.Text })],
                response,
            )[0];
        },

        add_post: async (
            text: string,
            blobs: [string, Uint8Array][],
            parent: number[],
            realm: string[],
            extension: Uint8Array[],
        ): Promise<JsonValue | null> => {
            const arg = IDL.encode(
                [
                    IDL.Text,
                    IDL.Vec(IDL.Tuple(IDL.Text, IDL.Vec(IDL.Nat8))),
                    IDL.Opt(IDL.Nat64),
                    IDL.Opt(IDL.Text),
                    IDL.Opt(IDL.Vec(IDL.Nat8)),
                ],
                [text, blobs, parent, realm, extension],
            );
            const response = await call_raw(undefined, "add_post", arg);
            if ("Err" in response) {
                return response;
            }
            return IDL.decode(
                [IDL.Variant({ Ok: IDL.Nat64, Err: IDL.Text })],
                response,
            )[0];
        },
        add_post_data: async (
            text: string,
            realm: string[],
            extension: Uint8Array[],
        ): Promise<JsonValue | null> => {
            const arg = IDL.encode(
                [IDL.Text, IDL.Opt(IDL.Text), IDL.Opt(IDL.Vec(IDL.Nat8))],
                [text, realm, extension],
            );
            const response = await call_raw(undefined, "add_post_data", arg);
            if ("Err" in response) {
                return response;
            }
            return IDL.decode(
                [IDL.Variant({ Ok: IDL.Null, Err: IDL.Text })],
                response,
            )[0];
        },
        add_post_blob: async (
            id: string,
            blob: Uint8Array,
        ): Promise<JsonValue | null> => {
            const arg = IDL.encode([IDL.Text, IDL.Vec(IDL.Nat8)], [id, blob]);
            const response = await call_raw(undefined, "add_post_blob", arg);
            if ("Err" in response) {
                return response;
            }
            return IDL.decode(
                [IDL.Variant({ Ok: IDL.Null, Err: IDL.Text })],
                response,
            )[0];
        },
        set_avatar: async (blob: Uint8Array): Promise<JsonValue | null> => {
            const arg = IDL.encode([IDL.Vec(IDL.Nat8)], [blob]);
            const response = await call_raw(undefined, "set_avatar", arg);
            if ("Err" in response) {
                return response;
            }
            return IDL.decode(
                [IDL.Variant({ Ok: IDL.Null, Err: IDL.Text })],
                response,
            )[0];
        },
        remove_avatar: async (): Promise<JsonValue | null> => {
            const arg = IDL.encode([], []);
            const response = await call_raw(undefined, "remove_avatar", arg);
            if ("Err" in response) {
                return response;
            }
            return IDL.decode(
                [IDL.Variant({ Ok: IDL.Null, Err: IDL.Text })],
                response,
            )[0];
        },
        commit_post: async (): Promise<JsonValue | null> => {
            const arg = IDL.encode([], []);
            const response = await call_raw(undefined, "commit_post", arg);
            if ("Err" in response) {
                return response;
            }
            return IDL.decode(
                [IDL.Variant({ Ok: IDL.Nat64, Err: IDL.Text })],
                response,
            )[0];
        },
        edit_post: async (
            id: number,
            text: string,
            blobs: [string, Uint8Array][],
            patch: string,
            realm: string[],
        ): Promise<JsonValue | null> => {
            const arg = IDL.encode(
                [
                    IDL.Nat64,
                    IDL.Text,
                    IDL.Vec(IDL.Tuple(IDL.Text, IDL.Vec(IDL.Nat8))),
                    IDL.Text,
                    IDL.Opt(IDL.Text),
                ],
                [id, text, blobs, patch, realm],
            );
            const response = await call_raw(undefined, "edit_post", arg);
            if ("Err" in response) {
                return response;
            }
            return IDL.decode(
                [IDL.Variant({ Ok: IDL.Null, Err: IDL.Text })],
                response,
            )[0];
        },
        icp_account_balance: async (address: string): Promise<BigInt> => {
            const arg = IDL.encode(
                [IDL.Record({ account: IDL.Vec(IDL.Nat8) })],
                [{ account: hexToBytes(address) }],
            );
            const response = await query_raw(
                ICP_LEDGER_ID.toString(),
                "account_balance",
                arg,
            );

            if (!response) {
                return BigInt(-1);
            }
            return (
                IDL.decode([IDL.Record({ e8s: IDL.Nat64 })], response)[0] as any
            ).e8s;
        },

        // With a creation time the ledger recognizes a transfer that is sent a second time, so
        // repeating one that got no answer can't pay twice.
        icrc_transfer: async (
            token: Principal,
            recipient: Principal,
            amount: number | bigint,
            fee: number | bigint,
            createdAt?: bigint,
        ): Promise<IcrcTransferResult> => {
            try {
                const canister = IcrcLedgerCanister.create({
                    canisterId: Principal.from(token),
                    agent,
                });
                await canister.transfer({
                    to: { owner: recipient, subaccount: [] },
                    amount: BigInt(amount),
                    fee: BigInt(fee),
                    created_at_time: createdAt,
                });
                return { sent: true };
            } catch (e) {
                const err = e as IcrcTransferError<any>;
                if (!err.errorType) {
                    console.error(e);
                    return { sent: false, error: "", message: UNCLEAR_RESULT };
                }
                const error = Object.keys(err.errorType)[0];
                // Either our own explanation or the name of the error, e.g. `InsufficientFunds`.
                return {
                    sent: false,
                    error,
                    message:
                        err.errorType.GenericError?.message ||
                        error
                            .replace(/([A-Z])/g, " $1")
                            .trim()
                            .toLowerCase(),
                };
            }
        },

        icp_transfer: async (
            account: string,
            e8s: number | bigint,
            createdAt?: bigint,
        ) => {
            const arg = IDL.encode(
                [
                    IDL.Record({
                        to: IDL.Vec(IDL.Nat8),
                        amount: IDL.Record({ e8s: IDL.Nat64 }),
                        fee: IDL.Record({ e8s: IDL.Nat64 }),
                        memo: IDL.Nat64,
                        created_at_time: IDL.Opt(
                            IDL.Record({ timestamp_nanos: IDL.Nat64 }),
                        ),
                    }),
                ],
                [
                    {
                        to: hexToBytes(account),
                        amount: { e8s },
                        fee: { e8s: ICP_DEFAULT_FEE },
                        memo: 0,
                        created_at_time:
                            createdAt === undefined
                                ? []
                                : [{ timestamp_nanos: createdAt }],
                    },
                ],
            );
            const response = await call_raw(ICP_LEDGER_ID, "transfer", arg);
            if ("Err" in response) {
                return response;
            }
            try {
                return IDL.decode(
                    [IDL.Variant({ Ok: IDL.Nat64, Err: IcpTransferError })],
                    response,
                )[0] as any;
            } catch (_) {
                // A refusal this page doesn't know yet: it comes without its name.
                return IDL.decode(
                    [IDL.Variant({ Ok: IDL.Nat64, Err: IDL.Unknown })],
                    response,
                )[0] as any;
            }
        },

        account_balance: async (
            token: Principal,
            account: IcrcAccount,
        ): Promise<bigint> => {
            const canister = IcrcLedgerCanister.create({
                canisterId: Principal.from(token),
                agent,
            });
            return await canister.balance({
                certified: false,
                owner: account.owner,
                subaccount: account.subaccount,
            });
        },
    };
};

const getEffParams = <T>(args: T[]): T | T[] | null => {
    const values = args.filter((val) => typeof val != "undefined");
    if (values.length == 0) return null;
    if (values.length == 1) {
        return values[0];
    }
    return values;
};

const hexToBytes = (hex: string): Buffer => {
    const bytes = [];
    for (let c = 0; c < hex.length; c += 2)
        bytes.push(parseInt(hex.slice(c, c + 2), 16));
    return Buffer.from(bytes);
};
