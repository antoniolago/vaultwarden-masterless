import type { Page } from '@playwright/test';

/**
 * Shared by the filmed scenarios (`01`/`02`/`03`), not a test file itself.
 *
 * Everything here exists so the video shows *what* is happening while keeping
 * the screen free of caption text: a dot that follows the automation's pointer
 * and a keycap that appears only when a key is actually pressed (e.g. `F5`).
 * Both overlays hang off `<body>` and survive a reload (the keycap is persisted
 * in `sessionStorage`), because the interesting beat is the one after an F5.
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

/**
 * The keycap: only visible when a key is pressed, with the key name on it.
 *
 * It survives a reload via `sessionStorage` so an F5 keeps its badge on the
 * document that replaces the old one. Printable characters typed into a
 * password field are shown as a bullet, never the character.
 */
export const KEY_OVERLAY = () => {
    const STORAGE_KEY = 'pw-demo-last-key';
    const attach = () => {
        if (document.getElementById('pw-demo-key')) return;

        const style = document.createElement('style');
        style.textContent = `
            #pw-demo-key {
                position: fixed; z-index: 2147483646; left: 50%; bottom: 34px;
                transform: translate(-50%, 10px); padding: 10px 18px; min-width: 44px;
                border-radius: 10px; background: rgba(17, 19, 24, .93);
                border: 1px solid rgba(255, 82, 46, .9);
                box-shadow: 0 6px 22px rgba(0, 0, 0, .45), inset 0 -2px 0 rgba(255, 255, 255, .12);
                color: #fff; font: 700 18px/1 ui-monospace, SFMono-Regular, Menlo, monospace;
                text-align: center; letter-spacing: .5px; pointer-events: none;
                opacity: 0; transition: opacity .08s ease-out, transform .08s ease-out;
            }
            #pw-demo-key.show { opacity: 1; transform: translate(-50%, 0); }
        `;
        const el = document.createElement('div');
        el.id = 'pw-demo-key';
        document.body.appendChild(style);
        document.body.appendChild(el);

        let timer: number | undefined;
        const show = (label: string, ms = 750) => {
            el.textContent = label;
            el.classList.add('show');
            if (timer !== undefined) window.clearTimeout(timer);
            timer = window.setTimeout(() => el.classList.remove('show'), ms);
        };

        try {
            const raw = window.sessionStorage.getItem(STORAGE_KEY);
            if (raw) {
                const saved = JSON.parse(raw) as { label?: string; at?: number };
                if (saved && typeof saved.label === 'string' && Date.now() - (saved.at ?? 0) < 1500) {
                    show(saved.label, 1200);
                }
                window.sessionStorage.removeItem(STORAGE_KEY);
            }
        } catch { /* storage can be unavailable */ }

        document.addEventListener('keydown', (e) => {
            if (e.repeat) return;
            const key = e.key;
            if (['Shift', 'Control', 'Alt', 'Meta', 'CapsLock', 'OS'].includes(key)) return;
            let label = key;
            if (key === ' ') label = 'Space';
            else if (key.length === 1) label = key.toUpperCase();

            const target = e.target as HTMLElement | null;
            if (
                target && target.tagName === 'INPUT' &&
                (target as HTMLInputElement).type === 'password' && key.length === 1
            ) {
                label = '•';
            }
            try {
                window.sessionStorage.setItem(STORAGE_KEY, JSON.stringify({ label, at: Date.now() }));
            } catch { /* storage can be unavailable */ }
            show(label);
        }, true);
    };

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', attach, { once: true });
    } else {
        attach();
    }
};

export const beat = (page: Page, ms = 700) => page.waitForTimeout(ms);

/**
 * Dismiss the product tour and the one-time onboarding screens.
 *
 * A reload after dropping the session can bring the welcome modal back, and it
 * may sit behind the open item dialog — both are dismissed by invoking the
 * button's click directly so the recording never stalls on an overlay.
 */
export const skipTour = async (page: Page) => {
    for (let round = 0; round < 3; round++) {
        const tour = page.getByRole('dialog').filter({ hasText: /Welcome to Bitwarden/i });
        const skip = tour.getByRole('button', { name: /^Skip( tour)?$/i }).first();
        if (await skip.isVisible().catch(() => false)) {
            await skip.evaluate((el: HTMLElement) => el.click()).catch(() => {});
            await beat(page, 500);
        }
        const later = page.getByRole('button', { name: /Add it later/i });
        if (await later.isVisible().catch(() => false)) {
            await later.click({ timeout: 3000 }).catch(() => {});
            await page.getByRole('link', { name: /Skip to web app/i })
                .click({ timeout: 3000 }).catch(() => {});
            await beat(page, 800);
        }
        if (page.url().includes('setup-extension')) {
            await page.goto('/#/vault').catch(() => {});
            await beat(page, 800);
            continue;
        }
        if (!(await skip.isVisible().catch(() => false))) break;
    }
};
