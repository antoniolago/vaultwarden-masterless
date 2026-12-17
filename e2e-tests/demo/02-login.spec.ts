import { test, expect } from '@playwright/test';

import * as utils from '../global-utils';
import { loginThroughIdp } from './login-flow';
import { CURSOR_OVERLAY, KEY_OVERLAY, beat, skipTour } from './overlays';
import {
    createLoginItem,
    dropAppSession,
    ensureItemViewOpen,
    pressF5,
    revealPassword,
} from './vault-ui';

const users = utils.loadEnv();

/**
 * docs/assets/login.gif — the film of the passwordless login flow, with no
 * caption text: the only overlay besides the cursor is the keycap that appears
 * when a key is pressed (F5).
 *
 * Driven by `../record-login-gif.sh`, which starts Keycloak + Vaultwarden +
 * masterless with `SSO_ONLY=true` and `AUTO_SSO_ENABLED=true`, then calls the
 * demo config. Not part of the CI gate.
 *
 * Beats: zero-click SSO into the vault → create a Login item → F5 after the
 * app session is gone (the IdP session stays) → re-authenticate through the
 * IdP → open the item's dialog and reveal the password it stored.
 */
test.use({ video: 'on' });

test('login flow', async ({ page }) => {
    test.setTimeout(180_000);
    await page.addInitScript(CURSOR_OVERLAY);
    await page.addInitScript(KEY_OVERLAY);

    // No navigation here on purpose: `/` must be opened exactly once, because the
    // entry script sets a per-session attempt marker.
    await loginThroughIdp(page, users.user1, (ms) => beat(page, ms));

    await beat(page, 1_000);
    await skipTour(page);
    await beat(page, 900);

    const content = await page.content();
    expect(content).toMatch(/All vaults|Vaults|Get started/i);
    await beat(page, 500);

    // ------------------------------------------------------- create an item
    await createLoginItem(page);

    // ------------------------------------------------------------------ F5
    //
    // Drop the app session exactly as a returning browser would have lost it;
    // the IdP session stays, so the next step is re-authenticated without
    // typing a password. Then press F5.
    const dropped = await dropAppSession(page);
    console.log(`[demo] dropped ${dropped} localStorage keys + sessionStorage`);
    await beat(page, 400);

    // The redirect takes a moment and the film would cut straight from the
    // item dialog to the vault; slow the network for the length of this beat
    // (nothing faked — same flow, worse wifi).
    const cdp = await page.context().newCDPSession(page).catch(() => null);
    if (cdp) {
        await cdp.send('Network.enable').catch(() => {});
        await cdp.send('Network.emulateNetworkConditions', {
            offline: false, latency: 180,
            downloadThroughput: 3 * 1024 * 1024, uploadThroughput: 1024 * 1024,
        }).catch(() => {});
    }

    await pressF5(page);

    const reauthOk = await page.waitForURL(/#\/(vault|setup-extension)/, { timeout: 60_000 })
        .then(() => true).catch(() => false);
    console.log(`[demo] re-authentication ${reauthOk ? `landed on ${page.url()}` : `stopped at ${page.url()}`}`);

    if (!reauthOk) {
        await page.getByRole('button', { name: /^(Continue|Confirm|Yes|Allow)/i })
            .first().click({ timeout: 10_000 }).catch(() => {});
        await page.waitForURL(/#\/(vault|setup-extension)/, { timeout: 60_000 });
    }

    await page.waitForLoadState('networkidle').catch(() => {});
    if (cdp) {
        await cdp.send('Network.emulateNetworkConditions', {
            offline: false, latency: 0, downloadThroughput: -1, uploadThroughput: -1,
        }).catch(() => {});
        await cdp.detach().catch(() => {});
    }

    await skipTour(page);
    await page.waitForURL(/#\/vault/, { timeout: 30_000 }).catch(async () => {
        await page.goto('/#/vault').catch(() => {});
    });
    await beat(page, 900);
    await skipTour(page);

    // ------------------------------------------------- read the credential
    await ensureItemViewOpen(page);
    await beat(page, 800);
    await revealPassword(page);
    await beat(page, 1_800);

    expect(page.url()).toMatch(/#\/vault/);
    await beat(page, 600);
});
