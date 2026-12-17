import { expect, type Page } from '@playwright/test';
import { beat } from './overlays';

export const DEMO_ITEM = {
    name: 'GitHub',
    username: 'demo@example.com',
    password: 'S3cr3t!demo',
};

/** Type like a person so the keycap overlay shows the keys being pressed. */
export async function typeInto(
    page: Page,
    selector: string,
    text: string,
    delay = 55,
): Promise<void> {
    const field = page.locator(selector).first();
    await field.click();
    await beat(page, 150);
    await field.pressSequentially(text, { delay });
}

/** Store a Login item and leave the browser on its "View login" dialog. */
export async function createLoginItem(page: Page): Promise<void> {
    await page.getByRole('button', { name: /^Add$/ }).first().click();
    await beat(page, 500);
    await page.locator('.cdk-overlay-container').getByText('Login', { exact: true })
        .click({ timeout: 8000 });
    await beat(page, 700);
    await typeInto(page, 'input[formcontrolname="name"]', DEMO_ITEM.name);
    await typeInto(page, 'input[formcontrolname="username"]', DEMO_ITEM.username);
    await typeInto(page, 'input[formcontrolname="password"]', DEMO_ITEM.password);
    await beat(page, 600);
    await page.getByRole('button', { name: /^Save$/ }).first().click();
    await expect(page).toHaveURL(/#\/vault\?action=view/, { timeout: 15000 });
    await expect(page.getByRole('dialog').filter({ hasText: DEMO_ITEM.name }))
        .toBeVisible({ timeout: 15000 });
    await beat(page, 900);
}

/** Open the item's view when the re-authenticated session lands on the list. */
export async function ensureItemViewOpen(page: Page): Promise<void> {
    if (page.url().includes('action=view')) {
        const dialog = page.getByRole('dialog').filter({ hasText: DEMO_ITEM.name });
        if (await dialog.isVisible().catch(() => false)) return;
    }
    await page.getByText(DEMO_ITEM.name, { exact: true }).first().click();
    await expect(page.getByRole('dialog').filter({ hasText: DEMO_ITEM.name }))
        .toBeVisible({ timeout: 15000 });
}

/** Reveal the password in the open "View login" dialog and prove it is visible. */
export async function revealPassword(page: Page): Promise<void> {
    const toggle = page.getByRole('button', { name: 'Toggle visibility' }).first();
    await toggle.click({ timeout: 10000 });
    await expect(page.locator('body')).toContainText(DEMO_ITEM.password, { timeout: 10000 });
    await beat(page, 1000);
}

/**
 * What an F5 costs a returning browser: the app's own session. Cookies stay —
 * the IdP session (and, in the MFA film, the remember token) are exactly what
 * the films are about.
 */
export async function dropAppSession(page: Page): Promise<number> {
    const dropped = await page.evaluate(() => {
        const keep = /setupExtensionDismissed|vaultOnboarding|vaultTimeout|stateVersion|featureFlag|serverConfig|appId|anonymousAppId|deviceId|emailTwoFactorTokenRecord/i;
        const removed = Object.keys(localStorage).filter((k) => !keep.test(k));
        removed.forEach((k) => localStorage.removeItem(k));
        sessionStorage.clear();
        return removed.length;
    });
    await page.context().clearCookies({ name: 'VW_ML_SSO_ATTEMPT' }).catch(() => {});
    return dropped;
}

/**
 * Press F5 like a person would and make sure the browser actually reloads.
 * Headless Chromium does not honour the browser reload shortcut from
 * `keyboard.press`, so the key is still pressed (to show the keycap) and the
 * reload is issued right after. The badge is persisted in `sessionStorage` and
 * reappears on the new document.
 */
export async function pressF5(page: Page): Promise<void> {
    await page.keyboard.press('F5').catch(() => {});
    await beat(page, 120);
    await page.reload({ waitUntil: 'domcontentloaded' }).catch(() => {});
    await page.waitForLoadState('domcontentloaded').catch(() => {});
}
