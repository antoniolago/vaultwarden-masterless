import { firefox } from 'playwright';

const BASE = 'https://localhost:18443';

(async () => {
    const browser = await firefox.launch({ headless: true });
    const context = await browser.newContext({ locale: 'en-GB', ignoreHTTPSErrors: true });
    const page = await context.newPage();

    // Capture ALL network requests (filter out static assets)
    page.on('request', req => {
        const url = req.url();
        if (url.match(/\.(js|css|png|svg|woff2?|ico|map|ttf|eot)(\?|$)/)) return;
        console.log(`>> ${req.method()} ${url}`);
    });
    page.on('response', async resp => {
        const url = resp.url();
        if (url.match(/\.(js|css|png|svg|woff2?|ico|map|ttf|eot)(\?|$)/)) return;
        let body = '';
        try { body = (await resp.text()).substring(0, 300); } catch {}
        console.log(`<< ${resp.status()} ${url} | ${body}`);
    });
    page.on('console', msg => console.log(`CONSOLE [${msg.type()}]: ${msg.text()}`));
    page.on('pageerror', err => console.log(`PAGE ERROR: ${err.message}`));

    console.log('\n=== Step 1: Navigate to landing page ===');
    await page.goto(BASE + '/');
    await page.waitForTimeout(3000);
    console.log(`URL: ${page.url()}`);

    console.log('\n=== Step 2: Fill email and click "Use single sign-on" ===');
    await page.locator('input[type=email].vw-email-sso').fill('test@yopmail.com');
    await page.getByRole('button', { name: /Use single sign-on/ }).click();
    await page.waitForTimeout(5000);
    console.log(`URL: ${page.url()}`);

    // Check what page we're on
    const ssoCount = await page.getByRole('heading', { name: 'Single sign-on' }).count();
    const kcCount = await page.getByRole('heading', { name: 'Sign in to your account' }).count();
    console.log(`SSO identifier page: ${ssoCount > 0}, Keycloak page: ${kcCount > 0}`);

    if (kcCount > 0) {
        console.log('\n=== Step 3: Log in at Keycloak ===');
        await page.getByLabel(/Username/).fill('test');
        await page.getByLabel('Password', { exact: true }).fill('test');
        await page.getByRole('button', { name: 'Sign In' }).click();
        await page.waitForTimeout(10000);
        console.log(`URL after KC login: ${page.url()}`);
        console.log(`Page title: ${await page.title()}`);
        
        // Check for common elements
        const joinOrg = await page.getByRole('heading', { name: 'Join organisation' }).count();
        const login = await page.getByRole('heading', { name: 'Log in' }).count();
        const vault = await page.getByTitle('All vaults', { exact: true }).count();
        const ssoConn = page.url().includes('sso-connector');
        console.log(`Join org: ${joinOrg > 0}, Login: ${login > 0}, Vault: ${vault > 0}, sso-connector: ${ssoConn}`);
        
        // Check if we're on the key connector confirmation page
        const confirmKC = page.url().includes('confirm-key-connector');
        if (confirmKC) {
            console.log('\n=== Step 4: Key Connector Domain Confirmation ===');
            await page.getByRole('button', { name: 'Continue with log in' }).click();
            await page.waitForTimeout(15000);
            console.log(`URL after confirm: ${page.url()}`);
            console.log(`Page title: ${await page.title()}`);
            
            const headings = await page.getByRole('heading').allTextContents();
            console.log('Headings:', headings);
            const buttons = await page.getByRole('button').allTextContents();
            console.log('Buttons:', buttons);
            const labels = await page.getByRole('textbox').allTextContents();
            console.log('Textboxes:', labels);
        }
    }

    await browser.close();
})();
