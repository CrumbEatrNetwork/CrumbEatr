import { execSync } from "node:child_process";
import { expect, Page } from "@playwright/test";

export function exec(cmd: string): string {
    const result = execSync(cmd);

    return result.toString().replace(/(\r\n|\n|\r)/gm, "");
}

// Goes from the first step of one of the app's forms to its result: CONTINUE, then the button
// that sends, then waits for the headline of the result.
export async function confirmForm(page: Page, headline: string | RegExp) {
    await page.getByTestId("form-continue").click();
    await page.getByTestId("form-confirm").click();
    await expect(page.getByTestId("form-headline")).toHaveText(headline, {
        timeout: 30000,
    });
}

// Closes the result of a form. A result ignores taps in its first moment, so the button is
// pressed until the form is gone.
export async function closeForm(page: Page) {
    await expect(async () => {
        await page.getByTestId("form-close").click({ timeout: 1000 });
        await expect(page.getByTestId("form")).toBeHidden({ timeout: 1000 });
    }).toPass({ timeout: 15000 });
}
