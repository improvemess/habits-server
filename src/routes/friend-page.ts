import { Router, type Request, type RequestHandler, type Response } from 'express';
import { mergePaths, operation } from '../openapi/operation.js';
import { type FriendService } from '../services/friend-service.js';
import { type Lang, escapeHtml, landingPageHtml, sendLandingPage } from './landing-page.js';

/** Scheme the app registers for friends links without an App Link (spec 8.1, form C). */
const APP_SCHEME = 'improvemess-habits';

/** A friend code is 128 random bits as base64url; the spec allows 16 to 64 characters. */
const CODE_PATTERN = /^[A-Za-z0-9_-]{16,64}$/;

type FriendLinkState = 'valid' | 'used' | 'expired' | 'unknown';

export const openApiPaths = mergePaths(
  operation({
    method: 'get',
    path: '/friend/{code}',
    tag: 'Friends',
    summary: 'Friends link landing page',
    description: [
      'Small HTML page that the friends link (form A of the spec, section 8) opens in a browser.',
      'It shows no content, no person and no issuer name. In the browser, JavaScript reads the',
      'fingerprint, version and the optional `kind=mcp` and `sas=1` hints from the fragment',
      '(`#fp=<fingerprint>&v=1`, never sent to the server), derives the server base from the page',
      'address and offers an "open in app" link',
      `with the custom scheme \`${APP_SCHEME}://friend?s=<server-base>&c=<code>&fp=<fingerprint>&v=<version>[&kind=mcp][&sas=1]\``,
      'plus where to get the app. A link without fingerprint still works; the app then asks for a',
      'manual comparison. Used and expired codes are shown as such. The page only tells the holder of a',
      'code in which state it is; there is no search. Failed attempts (unknown, used and expired codes)',
      'count against `RATE_LIMIT_SECRETS`. `/friend` without a code does not exist.',
    ].join(' '),
    auth: 'none',
    pathParams: { code: 'Friend code from the friends link' },
    responses: {
      200: { description: 'Landing page for an open code', contentType: 'text/html' },
      404: { description: 'Unknown code (`friend_code_not_found`)', contentType: 'text/html' },
      410: {
        description: 'Code used (`friend_code_used`) or expired (`friend_code_expired`)',
        contentType: 'text/html',
      },
    },
    errors: { 429: 'Too many failed attempts from this client' },
  }),
);

const TEXT: Record<
  Lang,
  Record<FriendLinkState | 'title' | 'open' | 'getApp' | 'noFingerprint', string>
> = {
  de: {
    title: 'Freundschaftsanfrage',
    valid:
      'Jemand möchte sich mit dir in Improvemess Habits verbinden. Öffne den Link in der App; dort siehst du, von wem er kommt, und entscheidest selbst.',
    used: 'Dieser Link wurde bereits benutzt. Bitte um einen neuen Link.',
    expired: 'Dieser Link ist abgelaufen. Bitte um einen neuen Link.',
    unknown: 'Diesen Link gibt es nicht.',
    open: 'In Improvemess Habits öffnen',
    getApp: 'Du hast die App noch nicht? Hier gibt es sie:',
    noFingerprint:
      'Im Link fehlt der Fingerabdruck. Du kannst ihn trotzdem öffnen, vergleiche den Fingerabdruck dann in der App persönlich.',
  },
  en: {
    title: 'Friend request',
    valid:
      'Someone wants to connect with you in Improvemess Habits. Open the link in the app; it shows who it comes from and you decide.',
    used: 'This link was already used. Ask for a new one.',
    expired: 'This link has expired. Ask for a new one.',
    unknown: 'This link does not exist.',
    open: 'Open in Improvemess Habits',
    getApp: "Don't have the app yet? Get it here:",
    noFingerprint:
      'The link has no fingerprint. You can still open it, but then compare the fingerprint in person in the app.',
  },
};

const STATUS: Record<FriendLinkState, number> = {
  valid: 200,
  used: 410,
  expired: 410,
  unknown: 404,
};

function page(
  lang: Lang,
  state: FriendLinkState,
  code: string,
  appUrl: string,
  nonce: string,
): string {
  const t = TEXT[lang];
  const actions =
    state === 'valid'
      ? `<p id="no-fingerprint" hidden>${t.noFingerprint}</p>
    <p><a id="open" class="button" href="#" hidden>${t.open}</a></p>
    <p>${t.getApp} <a href="${escapeHtml(appUrl)}">${escapeHtml(appUrl)}</a></p>
    <script nonce="${nonce}">
      (function () {
        var params = new URLSearchParams(location.hash.slice(1));
        var fp = params.get('fp');
        if (fp !== null && !/^[0-9]{60}$/.test(fp)) fp = null;
        var version = params.get('v');
        if (version === null || !/^[0-9]{1,3}$/.test(version)) version = '1';
        var base = location.href.split('#')[0].replace(/\\/friend\\/[^/?]*([?].*)?$/, '');
        var kind = params.get('kind');
        var sas = params.get('sas');
        var query = new URLSearchParams();
        query.append('s', base);
        query.append('c', ${JSON.stringify(code)});
        if (fp !== null) query.append('fp', fp);
        query.append('v', version);
        // hints only; no other values than the known ones are passed on
        if (kind === 'mcp') query.append('kind', kind);
        if (sas === '1') query.append('sas', sas);
        if (fp === null) document.getElementById('no-fingerprint').hidden = false;
        var link = document.getElementById('open');
        link.href = '${APP_SCHEME}://friend?' + query.toString();
        link.hidden = false;
      })();
    </script>`
      : '';
  return landingPageHtml(
    lang,
    t.title,
    nonce,
    `    <p>${t[state]}</p>
    ${actions}`,
  );
}

/** The landing page of friends links of form A (`/friend/<code>`). */
export function createFriendPageRouter(
  friends: FriendService,
  appUrl: string,
  secretLimit: RequestHandler,
): Router {
  const router = Router();

  router.get('/friend/:code', secretLimit, (req: Request, res: Response) => {
    const code = String(req.params['code']);
    const state: FriendLinkState = CODE_PATTERN.test(code) ? friends.codeState(code) : 'unknown';
    sendLandingPage(req, res, STATUS[state], (lang, nonce) =>
      page(lang, state, code, appUrl, nonce),
    );
  });

  return router;
}
