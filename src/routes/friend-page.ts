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
      'manual comparison. Used, expired and unknown codes are shown as such, each with the next step',
      '(a used code still offers to open the app). The page only tells the holder of a code in which',
      'state it is; there is no search. Failed attempts (unknown, used and expired codes)',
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

interface Texts {
  title: string;
  about: string;
  next: string;
  noApp: string;
  open: string;
  openUsed: string;
  getApp: string;
  noFingerprint: string;
  /** What happened to a link that cannot be used any more, and the next step. */
  used: { heading: string; step: string };
  expired: { heading: string; step: string };
  unknown: { heading: string; step: string };
}

const TEXT: Record<Lang, Texts> = {
  de: {
    title: 'Ein Freund lädt dich ein',
    about:
      'Improvemess Habits ist ein Gewohnheits-Tracker, und dieser Link verbindet dich mit einem Freund, damit ihr Gewohnheiten miteinander teilen könnt, Ende-zu-Ende-verschlüsselt.',
    next: 'Öffne ihn in der App und sende die Anfrage: Sobald dein Freund annimmt, vergleicht ihr beide eine Reihe Emojis.',
    noApp: 'Du hast die App noch nicht? Installiere sie und öffne dann diesen Link noch einmal.',
    open: 'In der App öffnen',
    openUsed: 'App öffnen',
    getApp: 'App holen',
    noFingerprint:
      'Im Link fehlt ein Teil. Du kannst ihn trotzdem öffnen, vergleiche die Emojis dann persönlich oder in einem Anruf.',
    used: {
      heading: 'Dieser Link wurde schon benutzt',
      step: 'Warst du das? Öffne die App und sieh unter „Freunde“ nach. Wenn nicht, bitte deinen Freund um einen neuen Link.',
    },
    expired: {
      heading: 'Dieser Link ist abgelaufen',
      step: 'Bitte deinen Freund um einen neuen Link.',
    },
    unknown: {
      heading: 'Dieser Link ist nicht bekannt',
      step: 'Prüfe, ob du den ganzen Link hast, oder bitte deinen Freund um einen neuen.',
    },
  },
  en: {
    title: 'A friend invites you',
    about:
      'Improvemess Habits is a habit tracker, and this link connects you with a friend so you can share habits with each other, end-to-end encrypted.',
    next: 'Open it in the app and send the request: once your friend accepts, you both compare a row of emojis.',
    noApp: "Don't have the app yet? Install it, then open this link again.",
    open: 'Open in the app',
    openUsed: 'Open the app',
    getApp: 'Get the app',
    noFingerprint:
      'Part of the link is missing. You can still open it, but then compare the emojis in person or in a call.',
    used: {
      heading: 'This link was used already',
      step: 'Was that you? Open the app and look at Friends. If not, ask your friend for a new link.',
    },
    expired: { heading: 'This link has expired', step: 'Ask your friend for a new one.' },
    unknown: {
      heading: 'This link is not known',
      step: 'Check that you have the whole link, or ask your friend for a new one.',
    },
  },
};

const STATUS: Record<FriendLinkState, number> = {
  valid: 200,
  used: 410,
  expired: 410,
  unknown: 404,
};

/**
 * The button into the app. It is hidden until the script has built the form C link from the
 * fragment, which only the browser knows.
 */
function openInApp(label: string, code: string, nonce: string): string {
  return `    <a id="open" class="button" href="#" hidden>${label}</a>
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
        var hint = document.getElementById('no-fingerprint');
        if (hint !== null && fp === null) hint.hidden = false;
        var link = document.getElementById('open');
        link.href = '${APP_SCHEME}://friend?' + query.toString();
        link.hidden = false;
      })();
    </script>`;
}

function content(
  t: Texts,
  state: FriendLinkState,
  code: string,
  appUrl: string,
  nonce: string,
): string {
  const getApp = `    <a class="button secondary" href="${escapeHtml(appUrl)}" rel="noreferrer">${t.getApp}</a>`;
  if (state === 'valid') {
    return `    <div class="card"><p>${t.about}</p><p>${t.next}</p></div>
    <div id="no-fingerprint" class="banner" role="status" hidden><p>${t.noFingerprint}</p></div>
    <p class="note">${t.noApp}</p>
${openInApp(t.open, code, nonce)}
${getApp}`;
  }
  const { heading, step } = t[state];
  const banner = `    <div class="banner" role="status"><h2>${heading}</h2><p>${step}</p></div>`;
  // the app shows the friend of a used link, if it was this person who used it
  return `${banner}
${state === 'used' ? openInApp(t.openUsed, code, nonce) : getApp}`;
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
    sendLandingPage(req, res, STATUS[state], (lang, nonce) => {
      const t = TEXT[lang];
      return landingPageHtml(lang, t.title, nonce, content(t, state, code, appUrl, nonce));
    });
  });

  return router;
}
