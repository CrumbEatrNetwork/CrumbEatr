import { test, expect, Page, Dialog } from "@playwright/test";
import { resolve } from "node:path";
import { closeForm, confirmForm, exec } from "./command";

test.describe.configure({ mode: "serial" });

test.describe("Regular users flow", () => {
    let page: Page;
    let inviteLink: string;

    test.beforeAll(async ({ browser }) => {
        page = await browser.newPage();
    });

    // Each file works with a page of its own. Left open, it would keep running next to the tests
    // of the following files.
    test.afterAll(async () => {
        await page?.close();
    });

    test("Registration", async () => {
        await page.goto("/");

        // Registration flow
        await page.getByRole("button", { name: "CONNECT" }).click();
        await page.getByRole("button", { name: "PASSWORD" }).click();
        await page.getByPlaceholder("Enter your password...").fill("alice");
        await page.getByRole("button", { name: "JOIN" }).click();
        await page.waitForTimeout(1000);
        await page.getByPlaceholder("Enter your password...").fill("alice");
        await page.getByRole("button", { name: "JOIN" }).click();
        const alicePrincipal =
            "afqmt-iuwxe-fcmq2-gidf2-tqzx2-beg3a-jq7tp-he6c6-xr67k-rtnl7-aqe";
        await expect(page.getByText(alicePrincipal)).toBeVisible();
        exec(
            "dfx --identity local-minter ledger transfer --amount 1 --memo 0 ce8d1d9b278bf41f444a8e1686559f33029602274363e8f13a43e06461f312ab",
        );
        await page.getByRole("button", { name: "MINT CREDITS" }).click();
        await page.getByRole("button", { name: "CREATE USER" }).click();
        await page.getByPlaceholder("alphanumeric").fill("alice");
        await page
            .getByPlaceholder("tell us what we should know about you")
            .fill("I am a #CrumbEatr fan");
        await page.getByRole("button", { name: "SAVE" }).click();
        await expect(page).toHaveTitle("CrumbEatr");

        await page.goto("/#/inbox");
        await expect(
            page.getByRole("heading", { name: "INBOX" }),
        ).toBeVisible();
        await expect(
            page.getByText("Use #CrumbEatr as your personal blog"),
        ).toBeVisible();

        // Logout
        await page.getByTestId("toggle-user-section").click();
        await page.getByRole("link", { name: /.*LOGOUT.*/ }).click();
    });

    test("Login and post", async () => {
        // Login flow
        await page.getByRole("button", { name: "CONNECT" }).click();
        await page.getByRole("button", { name: "PASSWORD" }).click();
        await page.getByPlaceholder("Enter your password...").fill("alice");
        await page.getByRole("button", { name: "JOIN" }).click();
        await page.getByTestId("toggle-user-section").click();
        const profileButton = page.getByRole("link", { name: /.*alice.*/ });
        await expect(profileButton).toBeVisible();

        // Open our own profile and make sure it works
        await profileButton.click();
        await expect(
            page.getByRole("heading", { name: "Alice" }),
        ).toBeVisible();
        await expect(
            page.locator("p", { hasText: /I am a #CrumbEatr fan/ }),
        ).toBeVisible();

        // Create a post
        await page.getByRole("button", { name: "POST" }).click();
        await page.locator("textarea").fill("Hello world!");
        const imagePath = resolve(
            __dirname,
            "..",
            "src",
            "frontend",
            "assets",
            "apple-touch-icon.png",
        );
        const [fileChooser] = await Promise.all([
            page.waitForEvent("filechooser"),
            page.getByTestId("file-picker").click(),
        ]);
        await fileChooser.setFiles([imagePath]);
        await page.getByRole("button", { name: "SEND" }).click();
        await page.waitForURL(/#\/post\//);

        // Make sure the post loads
        await expect(
            page.locator("article", { hasText: /Hello world/ }),
        ).toBeVisible();
        // Exclude avatar imgs (post header now shows one) to target the post's content image.
        await expect(
            page
                .locator("article", { hasText: /Hello world/ })
                .locator("img:not(.avatar)"),
        ).toBeVisible();

        // Edit the post
        await page.getByTestId("post-info-toggle").click();
        await page.locator("button[title=Edit]").click();
        // The edit form opens empty and gets the text of the post a moment later.
        await expect(page.locator("textarea")).toHaveValue(/Hello world!/);
        const value = await page.locator("textarea").inputValue();
        await page
            .locator("textarea")
            .fill(value + "\n\n**Edit:** this is a post-scriptum");
        await page.getByRole("button", { name: "SEND" }).click();
        await page.waitForURL(/#\/post\//);
        await expect(page.getByText("post-scriptum")).toBeVisible();

        // Make sure the post is visible on the front page too
        await page.goto("/");

        // Look for the article with "Hello world!" content
        const postArticle = page.locator("article", {
            hasText: "Hello world!",
        });
        await expect(postArticle).toBeVisible();

        // Check that the edit is rendered properly (markdown **Edit:** becomes <strong>Edit:</strong>)
        await expect(
            postArticle.locator("strong", { hasText: "Edit:" }),
        ).toBeVisible();
        await expect(postArticle.getByText("post-scriptum")).toBeVisible();

        // Make sure the image is still there (exclude avatar imgs in the post header).
        await expect(postArticle.locator("img:not(.avatar)")).toBeVisible();
    });

    test("Wallet", async () => {
        // Test the wallet functionality
        await page.getByTestId("toggle-user-section").click();

        // The forms need no box of the browser. One that shows up anyway would block the page
        // until the test times out: close it and keep its text, so the test can show it.
        const unexpectedDialogs: string[] = [];
        const closeUnexpectedDialog = async (dialog: Dialog) => {
            console.log("Unexpected dialog:", dialog.message());
            unexpectedDialogs.push(dialog.message());
            await dialog.dismiss();
        };
        page.on("dialog", closeUnexpectedDialog);

        // Let's mint cycles
        await expect(page.getByTestId("credits-balance")).toHaveText("976");
        await page.getByTestId("mint-credits-button").click();
        await page.getByTestId("form-credits-2000").click();
        await page.getByTestId("form-continue").click();
        await expect(page.getByTestId("form-check-amount")).toHaveText(
            "2,000 credits",
        );
        await page.getByTestId("form-confirm").click();
        await expect(page.getByTestId("form-headline")).toHaveText(
            "2,000 credits added",
            { timeout: 30000 },
        );
        await closeForm(page);
        await expect(page.getByTestId("credits-balance")).toHaveText("2,976");

        // Once more, but the answer that tells about the new credits gets lost on the way back.
        // The credits are there all the same, and the form has to see that by itself.
        await page.evaluate(() => {
            const api = (window as any).api;
            const call = api.call.bind(api);
            let asked = 0;
            api.call = async (method: string, ...args: any[]) => {
                const answer = await call(method, ...args);
                if (method == "mint_credits" && ++asked == 2)
                    return {
                        Err: "there was no answer, please reload the page and check the result before you try again",
                    };
                return answer;
            };
        });
        await page.getByTestId("mint-credits-button").click();
        await page.getByTestId("form-credits-250").click();
        await page.getByTestId("form-continue").click();
        await expect(page.getByTestId("form-check-amount")).toHaveText(
            "250 credits",
        );
        await page.getByTestId("form-confirm").click();
        await expect(page.getByTestId("form-headline")).toHaveText(
            "250 credits added",
            { timeout: 30000 },
        );
        await closeForm(page);
        await expect(page.getByTestId("credits-balance")).toHaveText("3,226");

        // Let's transfer some ICP to a principal
        const icpBalance = parseFloat(
            await page.getByTestId("icp-balance").textContent(),
        );
        const transferAmount = (icpBalance / 4).toFixed(4);
        await page.getByTestId("icp-transfer-button").click();
        await page
            .getByTestId("form-recipient")
            .fill("bpqth-gaaaa-aaaaj-qntfq-cai");
        await page.getByTestId("form-amount").fill(transferAmount);
        await confirmForm(page, `${Number(transferAmount)} ICP sent`);
        await closeForm(page);

        // And to an account address. The ledger gets this transfer, but its first answer is
        // dropped on the way back, so the form can't know. Trying again must not pay twice.
        await page.evaluate(() => {
            const api = (window as any).api;
            const transfer = api.icp_transfer.bind(api);
            let dropped = false;
            api.icp_transfer = async (...args: any[]) => {
                const answer = await transfer(...args);
                if (dropped) return answer;
                dropped = true;
                throw new Error("the answer got lost");
            };
        });
        await page.getByTestId("icp-transfer-button").click();
        await page
            .getByTestId("form-recipient")
            .fill(
                "2e670a6cf5ec1a1387dc8e02da3279f8e9221c2191b6f7532f449bb439538f20",
            );
        await page.getByTestId("form-amount").fill(transferAmount);
        await confirmForm(page, "No answer");
        // A result ignores taps in its first moment.
        await page.waitForTimeout(600);
        await page.getByTestId("form-retry").click();
        await expect(page.getByTestId("form-headline")).toHaveText(
            `${Number(transferAmount)} ICP sent`,
            { timeout: 30000 },
        );
        await closeForm(page);

        // Each of the two transfers left the wallet once, with its fee. The wallet loads the
        // balance again after a transfer, so keep looking for a moment.
        await expect(async () => {
            const messages = await page
                .getByTestId("notice-text")
                .allTextContents();
            expect(unexpectedDialogs.concat(messages)).toEqual([]);
            const newBalance = parseFloat(
                await page
                    .getByTestId("icp-balance")
                    .textContent({ timeout: 2000 }),
            );
            expect(newBalance).toBeCloseTo(
                icpBalance - 2 * (Number(transferAmount) + 0.0001),
                6,
            );
        }).toPass({ timeout: 10000 });
        page.off("dialog", closeUnexpectedDialog);
    });

    test("Realms", async () => {
        // Now we can create a new realm
        await page.goto("/#/realms");
        await page.getByRole("button", { name: "CREATE" }).click();
        await page.getByPlaceholder("alphanumeric").fill("WONDERLAND");
        await page.getByTestId("realm-textarea").fill("Alice in wonderland");
        await page.getByRole("button", { name: "CREATE" }).click();

        // Make sure we're in the realm
        await page.getByTestId("realm-burger-button").click();
        await expect(page.getByRole("button", { name: "LEAVE" })).toBeVisible();

        // Now we can create a new post in the new realm
        await page.getByRole("button", { name: "POST" }).click();
        await page.locator("#form_undefined_3").fill("Hello from Alice!");
        await page.getByRole("button", { name: "SEND" }).click();

        // Make sure the post is visible on the front page and is labeled with realm tag
        await page.locator("#logo").click();
        await expect(
            page.locator("article", { hasText: "Hello from Alice!" }),
        ).toBeVisible();
        await expect(
            page.locator('[class="realm_span realm_tag"]').first(),
        ).toHaveText("WONDERLAND");
    });

    test("Invites", async () => {
        // Now we can create a new realm
        await page.goto("/#/invites");
        await page.getByRole("button", { name: "CREATE" }).click();
        inviteLink = await page.getByText(/.*#\/welcome.*/).textContent();
        await page.getByTestId("toggle-user-section").click();
        await page.getByRole("link", { name: /.*LOGOUT.*/ }).click();
        // The logout ends with a reload of the front page. Without waiting for it, it would
        // undo the navigation of the next test.
        await expect(
            page.getByRole("button", { name: "CONNECT" }),
        ).toBeVisible();
    });

    test("Registration by invite", async () => {
        await page.goto(inviteLink);
        await page.getByRole("button", { name: "PASSWORD" }).click();
        await page.getByPlaceholder("Enter your password...").fill("bob");
        await page.getByPlaceholder("Repeat your password...").fill("bob");
        await page.getByRole("button", { name: "JOIN" }).click();
        await page.getByPlaceholder("alphanumeric").fill("bob");
        await page
            .getByPlaceholder("tell us what we should know about you")
            .fill("Alice invited me");
        await page.getByRole("button", { name: "SAVE" }).click();
        await page.waitForURL(/\//);
    });

    test("Interacting with posts", async () => {
        await page
            .locator(".feed_item", { hasText: /Hello world/ })
            .getByTestId("reaction-picker")
            .click();
        // React with the 20 point reward
        await page
            .locator(".feed_item", { hasText: /Hello world/ })
            .locator('button[title="Reward points: 20"]')
            .first()
            .click({ delay: 3000 });
        // comment on the first post
        await page
            .locator(".feed_item", { hasText: /Hello world/ })
            .getByTestId("post-info-toggle")
            .click();
        await page.getByPlaceholder("Reply here...").focus();
        await page.locator("textarea").fill("Bob was here");
        await page.getByRole("button", { name: "SEND" }).click();

        // Wait because the UI waits for 4s before sending the command
        await page.waitForTimeout(4000);

        // Check data on the post page
        await page.locator("p", { hasText: /Hello world/ }).click();
        await page.waitForURL(/#\/post\//);
        await expect(
            page.getByTestId("post-comments-toggle").first(),
        ).toHaveText("1");
        await expect(
            page
                .locator(".post_box", { hasText: /Hello world/ })
                .getByTestId("100-reaction")
                .first(),
        ).toHaveText("🎄1");
        await page.locator("#logo").click();
        await page.waitForTimeout(2000);
    });

    test("User profile", async () => {
        // Check data on alice's profile
        await page.getByRole("link", { name: "alice" }).first().click();
        const rewards = Number(
            await page.locator("div:has-text('REWARDS') > code").textContent(),
        );
        expect(rewards).toBeGreaterThanOrEqual(20);

        await page.locator("div:has-text('ACCOUNTING') > code").click();
        await expect(page.locator(".popup_body")).toHaveText(
            /\+1 rewards.*response to post/,
        );
        await page.getByTestId("popup-close-button").click();

        await expect(page.locator("div:has-text('POSTS') > code")).toHaveText(
            "2",
        );
        await page.getByRole("heading", { name: "Interests" }).click();
        await expect(
            page
                .locator(
                    '[class="realm_span clickable padded_rounded right_half_spaced top_half_spaced"]',
                )
                .first(),
        ).toHaveText("WONDERLAND");
    });
});
