import { defineConfig } from '@playwright/test';

const utils = require('./global-utils');

utils.loadEnv();

/**
 * Config for `record-login-gif.sh` — the GIF recorder, not a test gate.
 *
 * Deliberately separate from `playwright.config.ts`: that config's globalSetup
 * builds the whole compose stack, and this one only films a login against a
 * stack the shell script already started. It also has to run in Chromium —
 * Playwright cannot record video in Firefox, which the main suite uses.
 */
export default defineConfig({
    testDir: './demo',
    fullyParallel: false,
    workers: 1,
    retries: 0,
    reporter: [['list']],
    timeout: 180 * 1000,

    use: {
        baseURL: process.env.DOMAIN,
        browserName: 'chromium',
        // The `chromium` channel runs the full browser in new-headless mode, so
        // recording needs a single download (`playwright install chromium`) and
        // not the separate chromium-headless-shell package.
        channel: 'chromium',
        locale: 'en-GB',
        viewport: { width: 1100, height: 760 },
        deviceScaleFactor: 1,
        video: { mode: 'on', size: { width: 1100, height: 760 } },
        ignoreHTTPSErrors: true,
        trace: 'off',
        launchOptions: { slowMo: 120 },
    },
});