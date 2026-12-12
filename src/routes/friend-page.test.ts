import { runInNewContext } from 'node:vm';
import request from 'supertest';
import { describe, expect, it } from 'vitest';
import { DAY, createHarness } from '../__tests__/harness.js';
import { createCode, newPerson } from '../__tests__/friends.js';
import { TEST_SERVER, auth, newKeys, registrationBody } from '../__tests__/identity.js';
import { type RegisterInput } from '../services/identity-service.js';

const harness = (env: Record<string, string> = {}): ReturnType<typeof createHarness> =>
  createHarness({ PUBLIC_URL: TEST_SERVER, RATE_LIMIT_IDENTITIES: '1000', ...env });

const FP = '158585780951736173157190013803370198175944679863226805195473';

/** Runs the inline script of a landing page against a fake browser and returns the app link. */
function openLink(html: string, href: string): { href: string; hint: boolean } {
  const script = /<script nonce="[^"]+">([\s\S]*?)<\/script>/.exec(html)?.[1] ?? '';
  const link = { href: '#', hidden: true };
  const hint = { hidden: true };
  const document = { getElementById: (id: string): object => (id === 'open' ? link : hint) };
  const hash = href.includes('#') ? href.slice(href.indexOf('#')) : '';
  runInNewContext(script, { document, location: { href, hash }, URLSearchParams });
  expect(link.hidden).toBe(false);
  return { href: link.href, hint: !hint.hidden };
}

describe('GET /friend/{code}', () => {
  it('shows a landing page with the open-in-app script for an open code', async () => {
    const { app } = harness();
    const alice = await newPerson(app);
    const code = await createCode(app, alice, { displayName: 'Alice' });
    const res = await request(app).get(`/friend/${code}`).set('Accept-Language', 'en').expect(200);
    expect(res.headers['content-type']).toContain('text/html');
    expect(res.headers['cache-control']).toBe('no-store');
    expect(res.headers['referrer-policy']).toBe('no-referrer');
    expect(res.headers['content-security-policy']).toMatch(/script-src 'nonce-[^']+'/);
    expect(res.text).toContain('noindex');
    expect(res.text).toContain('Open in the app');
    // no person content: neither the issuer name nor the fingerprint
    expect(res.text).not.toContain('Alice');
    expect(res.text).not.toContain(alice.identity.fingerprint);
  });

  it('needs nothing from outside and styles itself only with the nonce', async () => {
    const { app } = harness();
    const code = await createCode(app, await newPerson(app));
    const res = await request(app).get(`/friend/${code}`).expect(200);
    const nonce = /style-src 'nonce-([^']+)'/.exec(
      String(res.headers['content-security-policy']),
    )?.[1];

    expect(res.text).toContain(`<style nonce="${nonce}">`);
    expect(res.text).toContain('prefers-color-scheme: dark');
    expect(res.text).not.toMatch(/ src=|url\(|@import|<link| style=/);
  });

  it('builds the app link of form C from the fragment (spec vectors)', async () => {
    const { app } = harness();
    const alice = await newPerson(app);
    const code = await createCode(app, alice);
    const page = (await request(app).get(`/friend/${code}`).expect(200)).text;
    const link = openLink(page, `https://habits.example.com/habits/friend/${code}#fp=${FP}&v=1`);
    expect(link.href).toBe(
      `improvemess-habits://friend?s=https%3A%2F%2Fhabits.example.com%2Fhabits&c=${code}&fp=${FP}&v=1`,
    );
    expect(link.hint).toBe(false);
  });

  it('still opens a link without fingerprint and passes on the version', async () => {
    const { app } = harness();
    const code = await createCode(app, await newPerson(app));
    const page = (await request(app).get(`/friend/${code}`).expect(200)).text;
    const bare = openLink(page, `https://habits.example.com/friend/${code}`);
    expect(bare.href).toBe(
      `improvemess-habits://friend?s=https%3A%2F%2Fhabits.example.com&c=${code}&v=1`,
    );
    expect(bare.hint).toBe(true);
    // a malformed fingerprint is dropped, the version of a newer format is passed on unchanged
    const odd = openLink(page, `https://habits.example.com/friend/${code}#fp=12ab&v=2`);
    expect(odd.href).toBe(
      `improvemess-habits://friend?s=https%3A%2F%2Fhabits.example.com&c=${code}&v=2`,
    );
    expect(odd.hint).toBe(true);
  });

  it('passes the kind=mcp hint on to the app link and drops any other kind', async () => {
    const { app } = harness();
    const code = await createCode(app, await newPerson(app));
    const page = (await request(app).get(`/friend/${code}`).expect(200)).text;
    const open = (kind: string): string =>
      openLink(page, `https://habits.example.com/friend/${code}#fp=${FP}&v=1${kind}`).href;
    const person = `improvemess-habits://friend?s=https%3A%2F%2Fhabits.example.com&c=${code}&fp=${FP}&v=1`;

    expect(open('&kind=mcp')).toBe(`${person}&kind=mcp`);
    expect(open('')).toBe(person);
    expect(open('&kind=robot')).toBe(person);
  });

  it('passes the sas=1 hint on as the last parameter and drops any other value', async () => {
    const { app } = harness();
    const code = await createCode(app, await newPerson(app));
    const page = (await request(app).get(`/friend/${code}`).expect(200)).text;
    const open = (hints: string): string =>
      openLink(page, `https://habits.example.com/friend/${code}#fp=${FP}&v=1${hints}`).href;
    const person = `improvemess-habits://friend?s=https%3A%2F%2Fhabits.example.com&c=${code}&fp=${FP}&v=1`;

    expect(open('&sas=1')).toBe(`${person}&sas=1`);
    expect(open('&sas=1&kind=mcp')).toBe(`${person}&kind=mcp&sas=1`);
    expect(open('&sas=2')).toBe(person);
  });

  it('shows used, expired and unknown codes with their status', async () => {
    const { app, advance } = harness();
    const alice = await newPerson(app);
    const bob = await newPerson(app);
    const lang = { 'Accept-Language': 'de' };

    const used = await createCode(app, alice);
    await request(app)
      .post(`/api/v1/friend-codes/${used}/requests`)
      .set(...auth(bob.token))
      .send({})
      .expect(201);
    const usedPage = await request(app).get(`/friend/${used}`).set(lang).expect(410);
    expect(usedPage.text).toContain('schon benutzt');
    // whoever used the link finds the friend in the app, so the page still offers to open it
    expect(usedPage.text).toContain('App öffnen');
    expect(openLink(usedPage.text, `${TEST_SERVER}/friend/${used}#fp=${FP}&v=1`).href).toContain(
      `c=${used}`,
    );

    const expired = await createCode(app, alice);
    advance(DAY);
    const expiredPage = await request(app).get(`/friend/${expired}`).set(lang).expect(410);
    expect(expiredPage.text).toContain('abgelaufen');
    expect(expiredPage.text).toContain('neuen Link');
    expect(expiredPage.text).not.toContain('<script');

    const unknown = await request(app)
      .get('/friend/Zq3v1mT0cX8yWb2nA5rK4g')
      .set('Accept-Language', 'en')
      .expect(404);
    expect(unknown.text).toContain('This link is not known');
    expect(unknown.text).toContain('Get the app');
    expect(unknown.text).not.toContain('<script');
    await request(app).get('/friend/short').expect(404);
  });

  it('has no page without a code and works below the base path', async () => {
    const { app } = harness();
    await request(app).get('/friend').expect(404);
    await request(app).get('/friend/').expect(404);

    const prefixed = harness({ BASE_PATH: '/habits' });
    const issuer = prefixed.services.identities.register(
      TEST_SERVER,
      registrationBody(newKeys()) as unknown as RegisterInput,
    );
    const { code } = prefixed.services.friends.createCode(
      { kind: 'identity', identityId: issuer.identityId, personId: issuer.personId },
      undefined,
      undefined,
      undefined,
    );
    await request(prefixed.app).get(`/habits/friend/${code}`).expect(200);
    await request(prefixed.app).get(`/friend/${code}`).expect(404);
  });

  it('limits failed attempts', async () => {
    const { app } = harness({ RATE_LIMIT_SECRETS: '2' });
    const code = 'Zq3v1mT0cX8yWb2nA5rK4g';
    await request(app).get(`/friend/${code}`).expect(404);
    await request(app).get(`/friend/${code}`).expect(404);
    const res = await request(app).get(`/friend/${code}`).expect(429);
    expect(res.body.code).toBe('rate_limited');
  });

  it('keeps the code out of the access log', async () => {
    const { redactCodes } = await import('../app.js');
    expect(redactCodes('/habits/friend/Zq3v1mT0cX8yWb2nA5rK4g')).toBe('/habits/friend/:code');
  });
});
