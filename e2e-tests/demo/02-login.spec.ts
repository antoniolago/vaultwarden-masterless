import { test, expect } from '@playwright/test';

import * as utils from '../global-utils';
import { loginThroughIdp } from './login-flow';
import { CURSOR_OVERLAY, BANNER_OVERLAY, beat, banner, skipTour } from './overlays';

const users = utils.loadEnv();

/**
 * docs/assets/login.gif — the film of the login flow.
 *
 * Driven by `../record-login-gif.sh`, which starts Keycloak + Vaultwarden +
 * masterless with `SSO_ONLY=true` and `AUTO_SSO_ENABLED=true`, then calls the
 * demo config. Not part of the CI gate: it asserts nothing `sso_login.spec.ts`
 * does not already cover — it exists to produce a readable recording.
 *
 * The recorded run is the experience the project is for: the browser opens the
 * proxy and is already at the identity provider — no Vaultwarden login screen,
 * no email field — then lands in the vault. `login-flow.ts` still handles the
 * form-entry mode for a stack without auto-SSO.
 */

test.use({ video: 'on' });

test('login flow', async ({ page }) => {
    await page.addInitScript(CURSOR_OVERLAY);
    await page.addInitScript(BANNER_OVERLAY);

    // No navigation here on purpose: `/` must be opened exactly once, because the
    // entry script sets a per-session attempt marker. A second open would be
    // served the app untouched and the recording would fall back to the login
    // form — the opposite of what this film is meant to show.
    await loginThroughIdp(page, users.user1, (ms) => beat(page, ms));

    await beat(page, 1_200);

    // It renders a moment after the vault does, so skipTour waits instead of
    // sampling once.
    await skipTour(page);
    await beat(page, 1_400);

    const content = await page.content();
    expect(content).toMatch(/All vaults|Vaults|Get started/i);
    await beat(page, 700);

    // ------------------------------------------------------------------ F5
    //
    // The beat the product has to win: a session that is gone. There is no
    // master password to re-enter, so a dropped session costs a redirect through
    // the IdP — not a login form. This is also the honest way to film it: F5 on
    // `/#/vault` only re-renders the SPA, so the reload that matters is the one
    // on the entry point `/`, which is where the proxy hands the browser to the
    // identity provider.
    await banner(page, 'vault open — SSO only, never a master password');
    await beat(page, 1_100);

    await banner(page, 'F5 · app session dropped, IdP session still alive');
    await beat(page, 1_200);

    // Drop exactly what a returning browser would have lost: the app's session
    // token and the proxy's per-session attempt marker. The IdP session stays —
    // that is what makes the next step password-free. Only the token keys go:
    // clearing localStorage wholesale would also reset the onboarding flags and
    // the film would land on the extension screen instead of the vault.
    const dropped = await page.evaluate(() => {
        // Everything except the onboarding flags: those are per-user UI state, and
        // losing them would put the film on the extension screen instead of the
        // vault. What has to go is the session — the account state and the
        // per-tab storage the web vault keeps its token in.
        const keep = /setupExtensionDismissed|vaultOnboarding|vaultTimeout|stateVersion|featureFlag|serverConfig/i;
        const ls = Object.keys(localStorage);
        const removed = ls.filter((k) => !keep.test(k));
        removed.forEach((k) => localStorage.removeItem(k));
        const ss = Object.keys(sessionStorage);
        sessionStorage.clear();
        return { removed, ss };
    });
    console.log(`[demo] dropped ${dropped.removed.length} localStorage keys + ${dropped.ss.length} sessionStorage keys`);
    await page.context().clearCookies({ name: 'VW_ML_SSO_ATTEMPT' }).catch(() => {});

    await banner(page, 're-authenticating through the IdP — no email, no password');

    // The real redirect takes a few hundred milliseconds and the film would cut
    // from "session dropped" straight to "back in the vault" — the process, which
    // is the interesting part, would be one frame. So the network is slowed down
    // for the length of this beat: latency per hop, capped bandwidth. Nothing is
    // faked, it is the same flow with worse wifi.
    const cdp = await page.context().newCDPSession(page).catch(() => null);
    if (cdp) {
        await cdp.send('Network.enable').catch(() => {});
        await cdp.send('Network.emulateNetworkConditions', {
            offline: false, latency: 180,
            downloadThroughput: 3 * 1024 * 1024, uploadThroughput: 1024 * 1024,
        }).catch(() => {});
    }

    await page.goto('/', { waitUntil: 'domcontentloaded' });

    // The IdP answers from its own session, so nothing is typed and no form is
    // shown: the browser goes straight back to the vault.
    const reauthOk = await page.waitForURL(/#\/(vault|setup-extension)/, { timeout: 60_000 })
        .then(() => true).catch(() => false);
    console.log(`[demo] re-authentication ${reauthOk ? `landed on ${page.url()}` : `stopped at ${page.url()}`}`);

    if (!reauthOk) {
        // A consent screen or a confirm-key-connector landing is not a failure of
        // the flow, just one more click; treat it like the first login.
        await page.getByRole('button', { name: /^(Continue|Confirm|Yes|Allow)/i })
            .first().click({ timeout: 10_000 }).catch(() => {});
        await page.waitForURL(/#\/(vault|setup-extension)/, { timeout: 60_000 });
    }

    // Re-authenticated is re-authenticated, but the browser is new enough that the
    // web app still offers its extension — same two-step dismissal as the first
    // login, and the same asynchronous write that can bounce #/vault back.
    if (page.url().includes('setup-extension')) {
        await page.getByRole('button', { name: /Add it later/i }).click({ timeout: 15_000 }).catch(() => {});
        await page.getByRole('link', { name: /Skip to web app/i }).click({ timeout: 15_000 }).catch(() => {});
    }
    await page.waitForURL(/#\/vault/, { timeout: 30_000 }).catch(async () => {
        await page.goto('/#/vault').catch(() => {});
    });

    await page.waitForLoadState('networkidle').catch(() => {});
    if (cdp) {
        await cdp.send('Network.emulateNetworkConditions', {
            offline: false, latency: 0, downloadThroughput: -1, uploadThroughput: -1,
        }).catch(() => {});
        await cdp.detach().catch(() => {});
    }

    // Dropping the session also drops the tour dismissal, so the welcome modal is
    // back; the closing banner has to sit on top of a vault, not a modal.
    await skipTour(page);

    await banner(page, 're-authenticated by the IdP — still no master password');
    await beat(page, 1_800);

    expect(page.url()).toMatch(/#\/vault/);
    await beat(page, 600);
});