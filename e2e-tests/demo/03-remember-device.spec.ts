import { test, expect, type Page } from '@playwright/test';

import * as utils from '../global-utils';
import { loginThroughIdp } from './login-flow';
import { CURSOR_OVERLAY, KEY_OVERLAY, beat, skipTour } from './overlays';
import {
    createLoginItem,
    dropAppSession,
    ensureItemViewOpen,
    pressF5,
    revealPassword,
    typeInto,
} from './vault-ui';

const users = utils.loadEnv();

/**
 * docs/assets/mfa-login.gif — the same filmed flow with MFA turned on.
 *
 * Driven by `../record-login-gif.sh --mfa`, which starts Keycloak + Vaultwarden
 * + masterless + Mailpit (SMTP), seeds the account (01-seed) and films this
 * file.
 *
 * 1. Enable Authenticator-app 2FA through the real settings UI. For a Key
 *    Connector (passwordless) account Vaultwarden asks for an email OTP first;
 *    the code comes from Mailpit, the TOTP secret is read from the dialog and
 *    the code is entered to turn the factor on.
 * 2. Drop the app session and press F5: the SSO login now stops at the
 *    two-step screen. Enter the TOTP code and tick "remember this device".
 * 3. Create a Login item.
 * 4. Drop the app session again and press F5: no second-factor prompt this
 *    time — the proxy tells the page which account the device belongs to and
 *    the browser presents its own remember token — then open the item and
 *    reveal the password.
 *
 * The TOTP used to enrol is generated for the previous 30 s step, so the code
 * for the next login is a newer step and Vaultwarden does not reject it as
 * already used.
 */

function base32Decode(secret: string): Buffer {
    const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    const clean = secret.toUpperCase().replace(/[^A-Z2-7]/g, '');
    let bits = 0;
    let value = 0;
    const out: number[] = [];
    for (const ch of clean) {
        const idx = alphabet.indexOf(ch);
        if (idx === -1) continue;
        value = (value << 5) | idx;
        bits += 5;
        if (bits >= 8) {
            out.push((value >>> (bits - 8)) & 0xff);
            bits -= 8;
        }
    }
    return Buffer.from(out);
}

/** RFC 6238, 6 digits, 30 s — what Vaultwarden's authenticator provider expects. */
function totp(secret: string, at: number = Date.now()): string {
    const key = base32Decode(secret);
    const counter = Math.floor(at / 1000 / 30);
    const msg = Buffer.alloc(8);
    msg.writeUInt32BE(Math.floor(counter / 2 ** 32), 0);
    msg.writeUInt32BE(counter % 2 ** 32, 4);
    const hmac = require('crypto').createHmac('sha1', key).update(msg).digest();
    const offset = hmac[hmac.length - 1] & 0x0f;
    const code = ((hmac[offset] & 0x7f) << 24)
        | ((hmac[offset + 1] & 0xff) << 16)
        | ((hmac[offset + 2] & 0xff) << 8)
        | (hmac[offset + 3] & 0xff);
    return String(code % 1_000_000).padStart(6, '0');
}

const MAILPIT = process.env.MAILPIT_URL || 'http://127.0.0.1:8025';

async function clearMailpit(): Promise<void> {
    await fetch(`${MAILPIT}/api/v1/messages`, { method: 'DELETE' }).catch(() => {});
}

async function verificationCodeFromMailpit(): Promise<string> {
    for (let i = 0; i < 30; i++) {
        const list = await (await fetch(`${MAILPIT}/api/v1/messages`)).json() as any;
        for (const m of (list.messages ?? []) as any[]) {
            if (!/Verification Code/i.test(m.Subject ?? '')) continue;
            const md = await (await fetch(`${MAILPIT}/api/v1/message/${m.ID}`)).json() as any;
            const text = `${md.Text ?? ''}\n${md.HTML ?? ''}`;
            const mm = /verification code is:\s*(\d{6})/i.exec(text) || /\b(\d{6})\b/.exec(text);
            if (mm) return mm[1];
        }
        await new Promise((r) => setTimeout(r, 500));
    }
    throw new Error('verification code email never arrived in Mailpit');
}

/** Turn on Authenticator-app 2FA from the Security settings and return its key. */
async function enableAuthenticatorMfa(page: Page): Promise<string> {
    await clearMailpit();
    await page.goto('/#/settings/security/two-factor');
    await beat(page, 1_000);

    // Second "Manage" belongs to Authenticator app (Email is first, Duo last).
    // Clicking it makes Vaultwarden send the email OTP for user verification.
    await page.getByRole('button', { name: /^Manage$/ }).nth(1).click();
    await page.locator('#verificationCode').waitFor({ state: 'visible', timeout: 25_000 });
    await beat(page, 500);

    const code = await verificationCodeFromMailpit();
    await typeInto(page, '#verificationCode', code, 70);
    await beat(page, 500);
    await page.getByRole('button', { name: /^Continue$/ }).click();

    const keyEl = page.locator('app-two-factor-setup-authenticator code').first();
    await keyEl.waitFor({ state: 'visible', timeout: 15_000 });
    const key = (await keyEl.innerText()).trim().replace(/\s+/g, '');
    expect(key).toMatch(/^[A-Z2-7]{32}$/);
    await beat(page, 1_200);

    // A previous-step code is accepted and leaves the current step free for the
    // login that follows a few seconds later.
    await typeInto(page, 'app-two-factor-setup-authenticator input[formcontrolname="token"]',
        totp(key, Date.now() - 30_000), 80);
    await beat(page, 700);
    await page.getByRole('dialog').getByRole('button', { name: /^(Turn on|Enable)$/i }).click();
    await page.locator('app-two-factor-setup-authenticator')
        .waitFor({ state: 'detached', timeout: 15_000 }).catch(() => {});
    await beat(page, 1_000);
    console.log('[demo] authenticator MFA enabled through the settings UI');
    return key;
}

test.use({ video: 'on' });

test('mfa login and remembered device', async ({ page }) => {
    test.setTimeout(240_000);

    await page.addInitScript(CURSOR_OVERLAY);
    await page.addInitScript(KEY_OVERLAY);

    // Evidence that the mechanism — not luck — carries the remembered login.
    const hints: string[] = [];
    page.on('request', (request) => {
        if (request.url().includes('/vwml/remember-hint')) {
            console.log(`[demo] hint request: ${request.url()}`);
        }
        if (request.url().includes('/identity/connect/token')) {
            const body = (request.postData() ?? '')
                .replace(/two_factor_token=[^&]*/, (m) => `two_factor_token=<${m.length - 16} chars>`);
            console.log(`[demo] token POST: ${body.slice(0, 320)}`);
        }
    });
    page.on('response', async (response) => {
        if (!response.url().includes('/vwml/remember-hint')) return;
        const line = `${response.status()} ${await response.text().catch(() => '')}`.trim();
        console.log(`[demo] hint response: ${line}`);
        hints.push(line);
    });

    // ------------------------------------------------------ initial login
    await loginThroughIdp(page, users.user1, (ms) => beat(page, ms));
    await beat(page, 1_000);
    await skipTour(page);
    await beat(page, 700);

    // ------------------------------------------- enable MFA through the UI
    const totpKey = await enableAuthenticatorMfa(page);

    // ------------------------------- drop session, F5 → MFA login + remember
    await page.goto('/#/vault');
    await beat(page, 900);
    await skipTour(page);
    await dropAppSession(page);
    await beat(page, 300);
    await pressF5(page);

    const challenged = await page.waitForURL(/#\/(2fa|two-factor)/, { timeout: 90_000 })
        .then(() => true).catch(() => false);
    console.log(`[demo] after F5 with MFA enabled: ${challenged ? 'two-step screen' : page.url()}`);
    expect(challenged, 'the MFA-enabled account has to be challenged after F5').toBe(true);
    await beat(page, 800);

    const codeSelector = '#code, input[formcontrolname="code"], input[inputmode="numeric"], input[type="text"]';
    await page.locator(codeSelector).first().waitFor({ state: 'visible', timeout: 30_000 });
    await typeInto(page, codeSelector, totp(totpKey), 80);
    await beat(page, 700);

    const remember = page.locator('input[formcontrolname="remember"]');
    await remember.waitFor({ state: 'attached', timeout: 15_000 });
    await remember.check({ force: true });
    expect(await remember.isChecked(), 'the remember box has to be ticked for the token to exist').toBe(true);
    await beat(page, 1_000);

    await page.getByRole('button', { name: /continue|log in|verify|submit|enter/i }).first()
        .click({ timeout: 30_000 });
    await page.waitForURL(/#\/(vault|setup-extension)/, { timeout: 60_000 });
    await page.waitForLoadState('networkidle').catch(() => {});
    await skipTour(page);
    await page.waitForURL(/#\/vault/, { timeout: 30_000 }).catch(async () => {
        await page.goto('/#/vault').catch(() => {});
    });
    await beat(page, 1_000);
    await skipTour(page);

    // --------------------------------------------------- create credential
    await createLoginItem(page);

    // --------------------------------- F5 → remembered device skips 2FA
    const removed = await dropAppSession(page);
    console.log(`[demo] dropped ${removed} localStorage keys (remember token kept)`);
    await beat(page, 400);

    const cdp = await page.context().newCDPSession(page).catch(() => null);
    if (cdp) {
        await cdp.send('Network.enable').catch(() => {});
        await cdp.send('Network.emulateNetworkConditions', {
            offline: false, latency: 180,
            downloadThroughput: 3 * 1024 * 1024, uploadThroughput: 1024 * 1024,
        }).catch(() => {});
    }

    await pressF5(page);

    const backIn = await page.waitForURL(/#\/vault/, { timeout: 90_000 })
        .then(() => true).catch(() => false);
    console.log(`[demo] reload with the remembered device: ${backIn ? 'vault' : page.url()}`);
    expect(backIn, 'the remember token should have carried this login').toBe(true);

    await page.waitForLoadState('networkidle').catch(() => {});
    if (cdp) {
        await cdp.send('Network.emulateNetworkConditions', {
            offline: false, latency: 0, downloadThroughput: -1, uploadThroughput: -1,
        }).catch(() => {});
        await cdp.detach().catch(() => {});
    }

    const answered = hints.filter((h) => h.startsWith('200')).length;
    console.log(`[demo] remember-hint: ${hints.join(' | ') || '(none)'}`);
    expect(answered, 'the page has to learn its account from the proxy').toBeGreaterThan(0);

    await beat(page, 900);
    await skipTour(page);

    // ------------------------------------------------- read the credential
    await ensureItemViewOpen(page);
    await beat(page, 700);
    await revealPassword(page);
    await beat(page, 2_000);

    expect(page.url()).toMatch(/#\/vault/);
});
