import { randomBytes } from 'node:crypto';
import { type Request, type Response } from 'express';

/** Languages of the landing pages; chosen from `Accept-Language`, English is the fallback. */
export type Lang = 'de' | 'en';

const languageOf = (req: Request): Lang =>
  req.acceptsLanguages('en', 'de') === 'de' ? 'de' : 'en';

export function escapeHtml(value: string): string {
  return value.replace(/[&<>"']/g, (char) => `&#${char.charCodeAt(0)};`);
}

/**
 * Look of the friends design (improvemess/habits, docs/design/friends): the same CSS variables,
 * flat rounded cards and pill buttons, dark mode by `prefers-color-scheme`, system font only.
 */
const STYLES = `
      :root {
        --bg: #F2F3F8; --card: #FFFFFF; --text: #424242; --muted: #5C657B;
        --accent: #1565C0; --on-accent: #FFFFFF; --accent-soft: #DEE9F6; --accent-soft-ink: #0D4A91;
        --warn-soft: #FFF1D6; --warn-ink: #7A4A00;
        color-scheme: light dark;
      }
      @media (prefers-color-scheme: dark) {
        :root {
          --bg: #121212; --card: #212121; --text: #F5F5F5; --muted: #B0B6C3;
          --accent: #64B5F6; --on-accent: #101010; --accent-soft: #263C4F; --accent-soft-ink: #A8D4FA;
          --warn-soft: #3D3118; --warn-ink: #FFD27A;
        }
      }
      [hidden] { display: none !important; }
      body { margin: 0; background: var(--bg); color: var(--text); font: 0.9375rem/1.4 system-ui, sans-serif; overflow-wrap: break-word; }
      main { max-width: 480px; margin: 0 auto; padding: 32px 16px 16px; }
      h1 { font-size: 1.5rem; line-height: 1.2; margin: 0 0 16px; }
      p { margin: 0; }
      p + p { margin-top: 12px; }
      .card, .banner { padding: 16px 18px; margin-bottom: 12px; }
      .card { background: var(--card); border-radius: 20px; }
      .banner { background: var(--warn-soft); color: var(--warn-ink); border-radius: 16px; padding: 12px 16px; }
      .banner h2 { font-size: inherit; margin: 0; }
      .note { color: var(--muted); font-size: 0.8125rem; padding: 0 4px; margin-bottom: 12px; }
      .button { display: flex; align-items: center; justify-content: center; box-sizing: border-box; min-height: 54px; margin-top: 8px; padding: 8px 20px; border-radius: 27px; background: var(--accent); color: var(--on-accent); font-size: 1rem; font-weight: 700; text-align: center; text-decoration: none; }
      .button.secondary { min-height: 48px; background: var(--accent-soft); color: var(--accent-soft-ink); }
      .button:focus-visible { outline: 3px solid var(--accent); outline-offset: 2px; }
`;

/** The document around the content of a landing page: no external resources, nonce for the inline style. */
export function landingPageHtml(lang: Lang, title: string, nonce: string, content: string): string {
  return `<!DOCTYPE html>
<html lang="${lang}">
  <head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="robots" content="noindex, nofollow">
    <meta name="referrer" content="no-referrer">
    <title>${title}</title>
    <style nonce="${nonce}">${STYLES}    </style>
  </head>
  <body>
    <main>
    <h1>${title}</h1>
${content}
    </main>
  </body>
</html>
`;
}

/**
 * Sends a landing page with the hardening every page of the server gets: a CSP that allows only
 * the page's own nonce-protected script and style, no caching, no referrer.
 */
export function sendLandingPage(
  req: Request,
  res: Response,
  status: number,
  render: (lang: Lang, nonce: string) => string,
): void {
  const nonce = randomBytes(16).toString('base64');
  res
    .status(status)
    .set({
      'Content-Type': 'text/html; charset=utf-8',
      'Cache-Control': 'no-store',
      'Content-Security-Policy': `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'nonce-${nonce}'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`,
      'Referrer-Policy': 'no-referrer',
      Vary: 'Accept-Language',
    })
    .send(render(languageOf(req), nonce));
}
