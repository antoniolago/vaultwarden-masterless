import type { Page } from '@playwright/test';

/**
 * Shared by the filmed scenarios (`01`/`02`/`03`), not a test file itself.
 *
 * Everything here exists so the video shows *what* is happening: a dot that
 * follows the automation's pointer, a caption pinned to the top, and the pacing
 * helpers. Both overlays hang off `<body>` and survive a reload (the caption
 * text lives in `sessionStorage`), because the interesting beats are the ones
 * after an F5.
 */

/** A dot that follows the automation's pointer, so the video shows the clicks. */
export const CURSOR_OVERLAY = () => {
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

export const beat = (page: Page, ms = 700) => page.waitForTimeout(ms);

/**
 * The first visit to a vault greets the account with a product tour, and so does
 * a visit after the session was dropped — the dismissal flag is part of what the
 * re-authentication beat throws away. Skip it wherever it shows up.
 */
export const skipTour = async (page: Page) => {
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
export const BANNER_OVERLAY = () => {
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

export const banner = async (page: Page, text: string) => {
    // The IdP is another origin and `about:blank` has no storage at all; a caption
    // is cosmetic, so a page that cannot hold it is simply skipped.
    const stored = await page
        .evaluate((t) => {
            try {
                sessionStorage.setItem('pw-demo-banner', t);
                return true;
            } catch {
                return false;
            }
        }, text)
        .catch(() => false);
    if (!stored) return;
    await page.evaluate(() => {
        const el = document.getElementById('pw-demo-banner');
        const t = sessionStorage.getItem('pw-demo-banner') || '';
        if (!el) return;
        el.textContent = t;
        el.style.display = t ? 'block' : 'none';
    });
};

