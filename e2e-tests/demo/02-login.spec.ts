import { test, expect, type Page } from '@playwright/test';

import * as utils from '../global-utils';
import { loginThroughIdp } from './login-flow';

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

/** A dot that follows the automation's pointer, so the video shows the clicks. */
const CURSOR_OVERLAY = () => {
    const attach = () => {
        if (document.getElementById('pw-demo-cursor')) return;

        const style = document.createElement('style');
        style.textContent = `
            #pw-demo-cursor {
                position: fixed; z-index: 2147483647; width: 20px; height: 20px;
                left: 0; top: 0; margin: -10px 0 0 -10px; border-radius: 50%;
                background: rgba(255, 82, 46, .38); border: 2px solid rgba(255, 82, 46, .95);
                box-shadow: 0 0 14px rgba(255, 82, 46, .7); opacity: 0;
                pointer-events: none; transition: transform .09s ease-out, background .12s ease-out;
            }
            #pw-demo-cursor.press { transform: scale(.6); background: rgba(255, 82, 46, .9); }
        `;
        const dot = document.createElement('div');
        dot.id = 'pw-demo-cursor';

        // Everything hangs off <body>: an element appended to <html> before the
        // parser runs is discarded, and the dot then simply never appears.
        document.body.appendChild(style);
        document.body.appendChild(dot);

        document.addEventListener('mousemove', (e) => {
            dot.style.left = `${e.clientX}px`;
            dot.style.top = `${e.clientY}px`;
            dot.style.opacity = '1';
        }, true);
        document.addEventListener('mousedown', () => dot.classList.add('press'), true);
        document.addEventListener('mouseup', () => dot.classList.remove('press'), true);
    };

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', attach, { once: true });
    } else {
        attach();
    }
};

const beat = (page: Page, ms = 700) => page.waitForTimeout(ms);

/**
 * The first visit to a vault greets the account with a product tour, and so does
 * a visit after the session was dropped — the dismissal flag is part of what the
 * re-authentication beat throws away. Skip it wherever it shows up.
 */
const skipTour = async (page: Page) => {
    const tourSkip = page.getByRole('button', { name: /^Skip( tour)?$/i }).first();
    const appeared = await tourSkip.waitFor({ state: 'visible', timeout: 8_000 })
        .then(() => true).catch(() => false);
    if (!appeared) return;
    await beat(page, 500);
    await tourSkip.click({ timeout: 10_000 }).catch(() => {});
    await beat(page, 700);
};

/**
 * A caption pinned to the top of the page, so the film says what it is showing.
 *
 * It reads its text from `sessionStorage`, which survives a reload: the F5 beat
 * re-creates the document, and the caption has to come back with it.
 */
const BANNER_OVERLAY = () => {
    const paint = () => {
        let el = document.getElementById('pw-demo-banner');
        if (!el) {
            el = document.createElement('div');
            el.id = 'pw-demo-banner';
            el.style.cssText = [
                'position:fixed', 'z-index:2147483646', 'left:50%', 'top:18px',
                'transform:translateX(-50%)', 'padding:9px 16px', 'border-radius:999px',
                'font:600 13px/1.25 ui-monospace,SFMono-Regular,Menlo,monospace',
                'color:#fff', 'background:rgba(17,19,24,.93)',
                'border:1px solid rgba(255,82,46,.9)', 'box-shadow:0 6px 22px rgba(0,0,0,.45)',
                'pointer-events:none', 'white-space:nowrap', 'letter-spacing:.2px',
            ].join(';');
            document.body.appendChild(el);
        }
        const text = sessionStorage.getItem('pw-demo-banner') || '';
        el.textContent = text;
        el.style.display = text ? 'block' : 'none';
    };

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', paint, { once: true });
    } else {
        paint();
    }
};

const banner = async (page: Page, text: string) => {
    await page.evaluate((t) => sessionStorage.setItem('pw-demo-banner', t), text);
    await page.evaluate(() => {
        const el = document.getElementById('pw-demo-banner');
        const t = sessionStorage.getItem('pw-demo-banner') || '';
        if (!el) return;
        el.textContent = t;
        el.style.display = t ? 'block' : 'none';
    });
};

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