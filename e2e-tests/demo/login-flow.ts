import { expect, type Page } from '@playwright/test';

export interface DemoUser {
    email: string;
    name: string;
    password: string;
}

/** Pacing hook: the filmed run waits between steps, the seed run does not. */
export type Pause = (ms: number) => Promise<void>;

/**
 * The login itself, shared by the seed and the filmed test.
 *
 * Two entry modes have to work, because the recorder can run the stack either way:
 *
 * - **Zero-click (`SSO_ONLY=true` + `AUTO_SSO_ENABLED=true`)**: `/` already left
 *   the app for the identity provider by the time the document settles. No
 *   Vaultwarden login screen, no email field — this is the intended experience
 *   and what the GIF shows.
 * - **Form entry (auto-SSO off)**: the web vault renders its own SSO form; the
 *   identifier is typed there and the button starts the flow.
 */
export async function loginThroughIdp(
    page: Page,
    user: DemoUser,
    pause: Pause = async () => {},
    opts: { expectVault?: boolean; stopAt2fa?: boolean } = {},
): Promise<void> {
    await page.goto('/', { waitUntil: 'domcontentloaded' });
    await page.waitForLoadState('networkidle');

    const kcUsername = page.locator('#username');
    const vwEmail = page.locator('input[type=email].vw-email-sso');

    // Whichever entry mode is configured, one of the two lands first.
    await Promise.race([
        kcUsername.waitFor({ state: 'visible', timeout: 60_000 }),
        vwEmail.waitFor({ state: 'visible', timeout: 60_000 }),
    ]).catch(() => {});

    if (!(await kcUsername.isVisible().catch(() => false))) {
        // Form entry: the proxy's entry script may add the identifier and submit
        // by itself; typing an email only pre-fills the SSO form.
        await vwEmail.waitFor({ state: 'visible', timeout: 30_000 });
        await vwEmail.click();
        await vwEmail.pressSequentially(user.email, { delay: 45 });
        await pause(500);

        await page.getByRole('button', { name: /Use single sign-on/ }).click();

        // The proxy shows its own "Loading" screen for a few seconds before it
        // hands the browser to the IdP, and a click inside that window is
        // silently dropped — so this is a retry, not just a longer timeout.
        const reached = await kcUsername.waitFor({ state: 'visible', timeout: 25_000 })
            .then(() => true).catch(() => false);
        if (!reached) {
            await page.getByRole('button', { name: /Use single sign-on/ }).click().catch(() => {});
            await kcUsername.waitFor({ state: 'visible', timeout: 45_000 });
        }
    }
    await pause(800);

    // The identity provider
    await kcUsername.click();
    await kcUsername.pressSequentially(user.name, { delay: 70 });
    await pause(300);
    await page.locator('#password').click();
    await page.locator('#password').pressSequentially(user.password, { delay: 70 });
    await pause(400);
    await page.locator('#kc-login').click();

    // Back through the proxy with the code; the SPA exchanges it for a token.
    await expect(page).toHaveTitle(/Vaultwarden Web/, { timeout: 60_000 });
    await page.waitForLoadState('networkidle');
    await pause(600);

    if (opts.stopAt2fa) {
        // The account has a second factor: the app routes to the two-step screen
        // instead of the vault, and the caller takes over from here. Key-connector
        // confirmation is included because a first login can still land there.
        await page.waitForURL(/#\/(2fa|two-factor|vault|confirm-key-connector)/, { timeout: 45_000 })
            .catch(() => {});
        await pause(300);
        return;
    }

    // The SPA can still be mid-flight when the title lands: it often stops at the
    // SSO callback first and only then routes to the Key Connector confirmation.
    // Sampling the URL once here made the whole run depend on that race.
    await page.waitForURL(/#\/(vault|confirm-key-connector|setup-extension)/, { timeout: 45_000 })
        .catch(() => {});
    await pause(300);

    // A brand-new account confirms the Key Connector domain first.
    if (page.url().includes('confirm-key-connector')) {
        const confirm = page.getByRole('button', { name: /^(Continue|Confirm)/ });
        await confirm.first().waitFor({ state: 'visible', timeout: 60_000 });
        await pause(900);
        await confirm.first().click();
        await page.waitForLoadState('networkidle');
    }

    // A browser that has never used the vault is offered the extension first;
    // "Add it later" opens a dialog whose skip control is a link to #/vault.
    if (page.url().includes('setup-extension')) {
        const later = page.getByRole('button', { name: /Add it later/i });
        await later.waitFor({ state: 'visible', timeout: 30_000 });
        await pause(900);
        await later.click();

        const skip = page.getByRole('link', { name: /Skip to web app/i });
        await skip.waitFor({ state: 'visible', timeout: 15_000 });
        await pause(900);
        await skip.click();
        await page.waitForLoadState('networkidle');

        // The dismissal is persisted per user, asynchronously: until that write
        // lands the route guard bounces #/vault straight back to this screen. So
        // retry the navigation instead of assuming one attempt is enough.
        const deadline = Date.now() + 20_000;
        while (Date.now() < deadline && page.url().includes('setup-extension')) {
            await page.goto('/#/vault').catch(() => {});
            await page.waitForTimeout(900);
        }
    }

    if (opts.expectVault === false) {
        // Seeding only needs the account to exist and the app to be unlocked. A
        // brand-new account can still be on the extension onboarding screen: the
        // flag it sets is per user and only takes effect afterwards, which is
        // exactly why the film runs a second, returning-user login.
        await expect(page).toHaveURL(/#\/(vault|setup-extension)/, { timeout: 30_000 });
        return;
    }

    await expect(page).toHaveURL(/#\/vault/, { timeout: 30_000 });
}