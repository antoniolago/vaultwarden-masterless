import { test, expect } from '@playwright/test';

import * as utils from '../global-utils';
import { loginThroughIdp } from './login-flow';

const users = utils.loadEnv();

/**
 * Step 1 of the login-GIF recording (`../record-login-gif.sh`): create the
 * passwordless account. Nothing here is filmed.
 *
 * A first login stops on the Key-Connector domain-confirmation screen, which a
 * returning user never sees and which would double the length of the GIF. The
 * recording therefore starts from a second, returning-user login
 * (`02-login.spec.ts`), and this file only has to run first — hence the numeric
 * prefix, since Playwright runs files alphabetically.
 */
test.use({ video: 'off' });

test('create the passwordless account', async ({ page }) => {
    // Seeding, not filming: the account has to exist when the camera rolls.
    await loginThroughIdp(page, users.user1, undefined, { expectVault: false });
    await expect(page).toHaveTitle(/Vaultwarden Web/);
});