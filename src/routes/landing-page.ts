import { randomBytes } from 'node:crypto';
import { type Request, type Response } from 'express';

/** Languages of the landing pages; chosen from `Accept-Language`, English is the fallback. */
export type Lang = 'de' | 'en';

export const languageOf = (req: Request): Lang =>
  req.acceptsLanguages('en', 'de') === 'de' ? 'de' : 'en';

export function escapeHtml(value: string): string {
  return value.replace(/[&<>"']/g, (char) => `&#${char.charCodeAt(0)};`);
}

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
    <style nonce="${nonce}">
      body { font-family: system-ui, sans-serif; max-width: 32rem; margin: 3rem auto; padding: 0 1rem; line-height: 1.5; color: #222; }
      .button { display: inline-block; padding: .75rem 1.25rem; border-radius: .5rem; background: #2e7d32; color: #fff; text-decoration: none; }
    </style>
  </head>
  <body>
    <h1>${title}</h1>
${content}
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
