// @ts-ignore
import DiffMatchPatch from "diff-match-patch";

// The older versions of a post are kept as patches: the text of a patch turns a version of the
// post into the one before it.

const dmp = new DiffMatchPatch();

const PAIR = /[\uD800-\uDBFF][\uDC00-\uDFFF]/g;
const PAIR_OR_HALF = /[\uD800-\uDBFF][\uDC00-\uDFFF]|[\uD800-\uDFFF]/g;
const PRIVATE_SIGN = /[-]/g;
const FIRST_PRIVATE_SIGN = 0xe000;
const LAST_PRIVATE_SIGN = 0xf8ff;
// The library's marks for the parts of a patch that are added and removed.
const INSERT = 1;
const DELETE = -1;

// Half a character can't be stored. It becomes the replacement sign, as it does on its way to the
// backend, so that a patch is made for the text that is really stored.
export const wellFormed = (text: string) =>
    text.replace(PAIR_OR_HALF, (found) => (found.length == 2 ? found : "�"));

export const applyPatch = (text: string, patch: string): [string, boolean[]] =>
    dmp.patch_apply(dmp.patch_fromText(patch), text);

// Whether the patch turns the first text into exactly the second one.
const reproduces = (A: string, B: string, patch: string) => {
    try {
        const [text, applied] = applyPatch(A, patch);
        return text == B && applied.every((done) => done);
    } catch (_) {
        return false;
    }
};

// The library writes every character outside of ASCII as up to twelve signs, and the size of a
// patch is limited. Such characters are written as they are; reading a patch takes both.
const compact = (patch: string) => {
    try {
        return patch.replace(/(?:%[89A-F][0-9A-F])+/g, (bytes) =>
            decodeURIComponent(bytes),
        );
    } catch (_) {
        return patch;
    }
};

// The library counts in halves of the characters outside of the basic plane, which most emojis
// are, and can put a cut between the two halves. Such a patch can't be written as text. Here the
// patches are made for copies of the texts in which every such character is one unused sign, and
// the real characters are put back afterwards.
const wholeCharacterPatches = (A: string, B: string) => {
    const signs = new Map<string, string>();
    const pairs = new Map<string, string>();
    let next = FIRST_PRIVATE_SIGN;
    const unusedSign = () => {
        while (next <= LAST_PRIVATE_SIGN) {
            const sign = String.fromCharCode(next++);
            if (!A.includes(sign) && !B.includes(sign)) return sign;
        }
        throw new Error("too many different characters");
    };
    const shortened = (text: string) =>
        text.replace(PAIR, (pair) => {
            let sign = signs.get(pair);
            if (!sign) {
                sign = unusedSign();
                signs.set(pair, sign);
                pairs.set(sign, pair);
            }
            return sign;
        });
    const restored = (text: string) =>
        text.replace(PRIVATE_SIGN, (sign) => pairs.get(sign) || sign);

    const a = shortened(A);
    const b = shortened(B);
    const patches: any[] = dmp.patch_make(a, b);
    for (const patch of patches) {
        // Both numbers say where the patch starts in the text as it is after the patches before
        // it, which up to there is the second text.
        if (patch.start1 !== patch.start2)
            throw new Error("unexpected patch positions");
        const start = patch.start2 as number;
        let longer = 0;
        for (let i = 0; i < start; i++) if (pairs.has(b[i])) longer++;
        patch.start1 = patch.start2 = start + longer;
        patch.length1 = patch.length2 = 0;
        patch.diffs = patch.diffs.map(([kind, text]: [number, string]) => {
            const real = restored(text);
            if (kind != INSERT) patch.length1 += real.length;
            if (kind != DELETE) patch.length2 += real.length;
            return [kind, real];
        });
    }
    return patches;
};

// The patch that turns the text A into the text B.
export const getPatch = (A: string, B: string): string => {
    let patch: string;
    try {
        patch = dmp.patch_toText(dmp.patch_make(A, B));
    } catch (_) {
        patch = dmp.patch_toText(wholeCharacterPatches(A, B));
        if (!reproduces(A, B, patch))
            throw new Error("the changes couldn't be written down");
    }
    const shorter = compact(patch);
    return shorter != patch && reproduces(A, B, shorter) ? shorter : patch;
};
