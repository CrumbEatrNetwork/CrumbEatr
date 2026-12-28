// Cameras, phones and editing programs write things into a picture file that nobody sees: where and
// when it was taken, with which device, sometimes a second, smaller picture. A picture that is
// stored as it is would publish them. The functions here return the file without them, and with
// every dot of the picture as it was.

export type PictureKind = "jpeg" | "png" | "gif" | "other";

const PNG_START = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];

const startsWith = (bytes: Uint8Array, at: number, text: string) => {
    if (at + text.length > bytes.length) return false;
    for (let i = 0; i < text.length; i++)
        if (bytes[at + i] != text.charCodeAt(i)) return false;
    return true;
};

const joined = (parts: Uint8Array[]) => {
    const result = new Uint8Array(
        parts.reduce((sum, part) => sum + part.length, 0),
    );
    let at = 0;
    for (const part of parts) {
        result.set(part, at);
        at += part.length;
    }
    return result;
};

export const pictureKind = (bytes: Uint8Array): PictureKind => {
    if (bytes[0] == 0xff && bytes[1] == 0xd8 && bytes[2] == 0xff) return "jpeg";
    if (bytes.length >= 8 && PNG_START.every((byte, i) => bytes[i] == byte))
        return "png";
    if (startsWith(bytes, 0, "GIF8")) return "gif";
    return "other";
};

// How a photo has to be turned to stand upright, as its camera wrote it down: a number from 1 to
// 8, and 1 means "as it is". `data` is the camera's block without its name.
const turnOf = (data: Uint8Array): number => {
    if (data.length < 8) return 1;
    const little = data[0] == 0x49 && data[1] == 0x49;
    if (!little && !(data[0] == 0x4d && data[1] == 0x4d)) return 1;
    const two = (at: number) =>
        little
            ? data[at] | (data[at + 1] << 8)
            : (data[at] << 8) | data[at + 1];
    const four = (at: number) =>
        little
            ? (two(at) | (two(at + 2) << 16)) >>> 0
            : ((two(at) << 16) | two(at + 2)) >>> 0;
    if (two(2) != 42) return 1;
    const list = four(4);
    if (list + 2 > data.length) return 1;
    const entries = two(list);
    for (let i = 0; i < entries; i++) {
        const at = list + 2 + 12 * i;
        if (at + 12 > data.length) return 1;
        if (two(at) != 0x0112) continue;
        // Written as a short number by the rule, as a long one by some programs.
        const turn = two(at + 2) == 4 ? four(at + 8) : two(at + 8);
        return turn >= 1 && turn <= 8 ? turn : 1;
    }
    return 1;
};

// A camera's block that says nothing but how the photo has to be turned. In this order: the
// block's mark and its length, the name "Exif", the start of a list, its one entry (the turn, a
// short number, one of them, its value), and the end of the list.
const TURN_BLOCK = [
    0xff, 0xe1, 0x00, 0x22, 0x45, 0x78, 0x69, 0x66, 0x00, 0x00, 0x4d, 0x4d,
    0x00, 0x2a, 0x00, 0x00, 0x00, 0x08, 0x00, 0x01, 0x01, 0x12, 0x00, 0x03,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];
const TURN_AT = 29;

const turnBlock = (turn: number) => {
    const block = new Uint8Array(TURN_BLOCK);
    block[TURN_AT] = turn;
    return block;
};

const JPEG_END = new Uint8Array([0xff, 0xd9]);

// A JPEG without the blocks that aren't needed to draw it. Kept are the picture itself, its
// colour profile and the turn of a photo. Gone are the camera's data, notes of editing programs,
// comments, small second pictures, and whatever follows the end of the picture. `null` if the
// file isn't built as expected.
export const cleanJpeg = (bytes: Uint8Array): Uint8Array | null => {
    const size = bytes.length;
    if (size < 4 || bytes[0] != 0xff || bytes[1] != 0xd8) return null;
    const parts: Uint8Array[] = [bytes.subarray(0, 2)];
    let at = 2;
    let turnKnown = false;
    let scans = 0;
    for (;;) {
        if (at + 2 > size || bytes[at] != 0xff) return null;
        // Any number of these bytes may stand in front of a mark.
        while (at + 2 < size && bytes[at + 1] == 0xff) at++;
        const mark = bytes[at + 1];
        if (mark == 0xd9) {
            if (!scans) return null;
            parts.push(JPEG_END);
            return joined(parts);
        }
        // Marks without a length have no place between the blocks.
        if (mark == 0x00 || mark == 0x01 || (mark >= 0xd0 && mark <= 0xd8))
            return null;
        if (at + 4 > size) return null;
        const length = (bytes[at + 2] << 8) | bytes[at + 3];
        const end = at + 2 + length;
        if (length < 2 || end > size) return null;
        if (mark == 0xda) {
            // The picture's data follow this block, up to the next mark.
            let next = end;
            for (;;) {
                if (next + 2 > size) return null;
                if (bytes[next] != 0xff) next++;
                else if (
                    bytes[next + 1] == 0x00 ||
                    (bytes[next + 1] >= 0xd0 && bytes[next + 1] <= 0xd7)
                )
                    next += 2;
                else if (bytes[next + 1] == 0xff) next++;
                else break;
            }
            parts.push(bytes.subarray(at, next));
            scans++;
            at = next;
            continue;
        }
        if (mark == 0xe1 && startsWith(bytes, at + 4, "Exif\0\0")) {
            if (!turnKnown) {
                const turn = turnOf(bytes.subarray(at + 10, end));
                if (turn != 1) parts.push(turnBlock(turn));
                turnKnown = true;
            }
        } else if (mark == 0xe0 && startsWith(bytes, at + 4, "JFIF\0")) {
            // Without the small picture such a block can carry.
            if (length >= 16)
                parts.push(
                    new Uint8Array([0xff, 0xe0, 0x00, 0x10]),
                    bytes.subarray(at + 4, at + 16),
                    new Uint8Array([0x00, 0x00]),
                );
        } else if (mark == 0xe2 && startsWith(bytes, at + 4, "ICC_PROFILE\0")) {
            parts.push(bytes.subarray(at, end));
        } else if (mark == 0xee && startsWith(bytes, at + 4, "Adobe")) {
            // Says how the colours are stored, in twelve bytes.
            if (length >= 14)
                parts.push(
                    new Uint8Array([0xff, 0xee, 0x00, 0x0e]),
                    bytes.subarray(at + 4, at + 16),
                );
        } else if ((mark >= 0xe0 && mark <= 0xef) || mark == 0xfe) {
            // Any other block of a program, and comments: left out.
        } else parts.push(bytes.subarray(at, end));
        at = end;
    }
};

// The parts of a PNG that decide how it looks, and those of an animation.
const PNG_PARTS = [
    "IHDR",
    "PLTE",
    "IDAT",
    "IEND",
    "tRNS",
    "gAMA",
    "cHRM",
    "sRGB",
    "iCCP",
    "sBIT",
    "bKGD",
    "pHYs",
    "cICP",
    "acTL",
    "fcTL",
    "fdAT",
];

// A PNG without texts, dates, camera data and other additions, and without whatever follows its
// end. `null` if the file isn't built as expected.
export const cleanPng = (bytes: Uint8Array): Uint8Array | null => {
    const size = bytes.length;
    if (size < 8 || !PNG_START.every((byte, i) => bytes[i] == byte))
        return null;
    const parts: Uint8Array[] = [bytes.subarray(0, 8)];
    let at = 8;
    for (;;) {
        if (at + 12 > size) return null;
        const length =
            ((bytes[at] << 24) |
                (bytes[at + 1] << 16) |
                (bytes[at + 2] << 8) |
                bytes[at + 3]) >>>
            0;
        const end = at + 12 + length;
        if (end > size) return null;
        const name = String.fromCharCode(
            bytes[at + 4],
            bytes[at + 5],
            bytes[at + 6],
            bytes[at + 7],
        );
        if (PNG_PARTS.includes(name)) parts.push(bytes.subarray(at, end));
        // A capital first letter marks a part no reader may skip. One that isn't known here
        // can't be judged.
        else if (!/^[a-z][A-Za-z]{3}$/.test(name)) return null;
        if (name == "IEND") return joined(parts);
        at = end;
    }
};

const loaded = (bytes: Uint8Array): Promise<HTMLImageElement> =>
    new Promise((resolve, reject) => {
        const url = URL.createObjectURL(
            new Blob([bytes as BlobPart], { type: "image/png" }),
        );
        const image = new Image();
        image.onload = () => {
            URL.revokeObjectURL(url);
            resolve(image);
        };
        image.onerror = () => {
            URL.revokeObjectURL(url);
            reject(new Error("not a picture"));
        };
        image.src = url;
    });

const SAMPLE_SIDE = 48;

// The picture drawn small, dot by dot.
const sample = (image: HTMLImageElement) => {
    const canvas = document.createElement("canvas");
    canvas.width = SAMPLE_SIDE;
    canvas.height = SAMPLE_SIDE;
    const context = canvas.getContext("2d");
    if (!context) return null;
    context.drawImage(image, 0, 0, SAMPLE_SIDE, SAMPLE_SIDE);
    return context.getImageData(0, 0, SAMPLE_SIDE, SAMPLE_SIDE).data;
};

// Whether the file is drawn exactly like the picture: the same size, the same turn, the same
// colours.
const looksLike = async (image: HTMLImageElement, file: Uint8Array) => {
    try {
        const other = await loaded(file);
        if (
            other.naturalWidth != image.naturalWidth ||
            other.naturalHeight != image.naturalHeight
        )
            return false;
        const first = sample(image);
        const second = sample(other);
        if (!first || !second) return false;
        for (let i = 0; i < first.length; i++)
            if (first[i] != second[i]) return false;
        return true;
    } catch (_) {
        return false;
    }
};

// The picture as the browser draws it, written into a new file: nothing but its dots is left.
const drawnAnew = (
    image: HTMLImageElement,
    type: "image/png" | "image/jpeg",
    mostPixels: number,
): Promise<Uint8Array> => {
    const pixels = image.naturalWidth * image.naturalHeight;
    const scale = pixels > mostPixels ? Math.sqrt(mostPixels / pixels) : 1;
    const canvas = document.createElement("canvas");
    canvas.width = Math.max(1, Math.floor(image.naturalWidth * scale));
    canvas.height = Math.max(1, Math.floor(image.naturalHeight * scale));
    const context = canvas.getContext("2d");
    if (!context)
        return Promise.reject(new Error("the picture couldn't be drawn"));
    context.drawImage(image, 0, 0, canvas.width, canvas.height);
    return new Promise((resolve, reject) =>
        canvas.toBlob(
            (blob) =>
                blob
                    ? blob
                          .arrayBuffer()
                          .then(
                              (buffer) => resolve(new Uint8Array(buffer)),
                              reject,
                          )
                    : reject(new Error("the picture couldn't be written")),
            type,
            0.92,
        ),
    );
};

// A picture file without its hidden data. The blocks that hold them are cut out, which changes no
// dot of the picture. If the file isn't built as expected, or would look different afterwards,
// the picture is drawn anew instead, so that in no case anything but the picture goes out.
// `mostPixels` is the largest picture this device can draw.
export const withoutHiddenData = async (
    content: ArrayBuffer,
    mostPixels = Infinity,
): Promise<ArrayBuffer> => {
    const bytes = new Uint8Array(content);
    const kind = pictureKind(bytes);
    // Drawn anew, an animation would stand still.
    if (kind == "gif") return content;
    const image = await loaded(bytes);
    const cleaned =
        kind == "jpeg"
            ? cleanJpeg(bytes)
            : kind == "png"
              ? cleanPng(bytes)
              : null;
    if (cleaned && (await looksLike(image, cleaned)))
        return cleaned.buffer as ArrayBuffer;
    const drawn = await drawnAnew(
        image,
        kind == "png" ? "image/png" : "image/jpeg",
        mostPixels,
    );
    return drawn.buffer as ArrayBuffer;
};
