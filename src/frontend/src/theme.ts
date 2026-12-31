// @ts-ignore
import template from "./style.css";
import { currentRealm } from "./common";
import { Theme } from "./types";

export const CUSTOM_THEME_MIN_TOKENS = 1200;

var shade = function (color: string, percent: number) {
    var num = parseInt(color.replace("#", ""), 16),
        amt = Math.round(2.55 * percent),
        R = (num >> 16) + amt,
        B = ((num >> 8) & 0x00ff) + amt,
        G = (num & 0x0000ff) + amt;
    return (
        0x1000000 +
        (R < 255 ? (R < 1 ? 0 : R) : 255) * 0x10000 +
        (B < 255 ? (B < 1 ? 0 : B) : 255) * 0x100 +
        (G < 255 ? (G < 1 ? 0 : G) : 255)
    )
        .toString(16)
        .slice(1);
};

export const getTheme = (name: string) => themes[name];

const themes: { [name: string]: Theme } = {
    black: {
        text: "#EDF0EF",
        background: "#000000",
        code: "White",
        clickable: "#FF6B47",
        accent: "#75FBA5",
        light_factor: 5,
        dark_factor: 5,
    },
    calm: {
        text: "#EDF0EF",
        background: "#343541",
        code: "White",
        clickable: "#FF6B47",
        accent: "#75FBA5",
    },
    classic: {
        text: "#EDF0EF",
        background: "#1c3239",
        code: "White",
        clickable: "#FF6B47",
        accent: "#75FBA5",
    },
    dark: {
        text: "#EDF0EF",
        background: "#1e1e23",
        code: "White",
        clickable: "#FF6B47",
        accent: "#75FBA5",
    },
    light: {
        text: "#101010",
        background: "#EAEAEA",
        code: "black",
        clickable: "#E55100",
        accent: "MediumSeaGreen",
    },
    midnight: {
        text: "#EDF0EF",
        background: "#111d2b",
        code: "White",
        clickable: "#FF6B47",
        accent: "#75FBA5",
    },
};

// Everybody sees these colors until a day after New Year, by the clock of the device. The chosen
// themes stay stored and come back by themselves.
const NEW_YEAR_THEME: Theme = {
    text: "#EBEBEB",
    background: "#000000",
    code: "#C4BC00",
    clickable: "#D19D01",
    accent: "#FDC700",
};
const newYearLeft = () => new Date(2027, 0, 2).getTime() - Date.now();
export const newYearColors = () =>
    newYearLeft() > 0 && newYearLeft() < 5 * 24 * 60 * 60 * 1000;
let newYearEnd: any;

const isColor = (value: any) =>
    typeof value == "string" && /^(#[0-9a-f]{3,8}|[a-z]{1,30})$/i.test(value);

export const parseTheme = (json?: string): Theme | undefined => {
    try {
        return json ? JSON.parse(json) : undefined;
    } catch (e) {
        console.error("Failed to parse a theme:", e);
        return undefined;
    }
};

// Themes of realms are created by other users and become a part of our stylesheet. That's why we only
// use the fields we know, and only if they really contain a color.
const palette = (theme: Theme): { [name: string]: string } => {
    const color = (name: string): string =>
        isColor(theme[name]) ? theme[name] : themes["black"][name];
    const background = color("background");
    const clickable = color("clickable");
    return {
        text: color("text"),
        background,
        code: color("code"),
        clickable,
        accent: color("accent"),
        light_background:
            "#" + shade(background, Number(theme.light_factor) || 3),
        dark_background:
            "#" + shade(background, Number(theme.dark_factor) || -5),
        frame: "#" + shade(background, 10),
        visited_clickable: "#" + shade(clickable, -20),
    };
};

export const applyTheme = (theme?: Theme) => {
    clearTimeout(newYearEnd);
    if (newYearColors())
        newYearEnd = setTimeout(() => applyTheme(theme), newYearLeft() + 1000);
    const colors = palette(
        newYearColors() ? NEW_YEAR_THEME : theme || themes["black"],
    );
    const styleNode = document.getElementById("style");
    if (!styleNode) return;
    styleNode.innerText = template.replace(
        /\$([a-z_]+)/g,
        (variable: string, name: string) => colors[name] || variable,
    );
    const element = document.getElementsByName("theme-color")[0];
    if (element) element.setAttribute("content", colors.background);
};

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

export const setTheme = (name: string) => {
    if (name === "custom") {
        if (!hasCustomThemeBalance()) {
            applyTheme(themes["black"]);
            return;
        }
        applyTheme(parseTheme(window.user?.settings?.custom_theme));
        return;
    }
    applyTheme(getTheme(name));
};

// If no realm is selected, set styling once.
export const setUI = (force?: boolean) => {
    if (!force && (currentRealm() || window.uiInitialized)) return;
    setTheme(window.user?.settings.theme);
    window.uiInitialized = true;
};

export const setRealmUI = (realm: string) => {
    window.realm = realm;
    if (window.user && window.user.settings.overrideRealmColors == "true")
        return;
    window.api.query("realms", [realm]).then((result: any) => {
        const theme = parseTheme(result?.[0]?.theme);
        if (theme) applyTheme(theme);
        else setUI(true);
    });
};
