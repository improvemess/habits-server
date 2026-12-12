import request from 'supertest';
import { afterEach, describe, expect, it } from 'vitest';
import { createHarness } from '../__tests__/harness.js';
import { newKeys, registrationBody } from '../__tests__/identity.js';

afterEach(() => {
  delete process.env['APP_VERSION'];
});

describe('system endpoints', () => {
  it('GET /health', async () => {
    const { app } = createHarness();
    const res = await request(app).get('/health').expect(200);
    expect(res.body.status).toBe('ok');
  });

  it('GET /version reads APP_VERSION', async () => {
    const { app } = createHarness();
    expect((await request(app).get('/version').expect(200)).body).toEqual({ version: 'dev' });
    process.env['APP_VERSION'] = '1.2.3';
    expect((await request(app).get('/version').expect(200)).body).toEqual({ version: '1.2.3' });
  });

  it('GET /.well-known/improvemess-habits-server', async () => {
    const { app } = createHarness();
    const res = await request(app).get('/.well-known/improvemess-habits-server').expect(200);
    expect(res.body).toEqual({
      apiVersions: ['v1'],
      version: 'dev',
      features: ['friends-v1', 'friends-sas-v1', 'writes-v1'],
    });
  });

  it('still answers discovery on the legacy path for older apps', async () => {
    const { app } = createHarness();
    const res = await request(app).get('/.well-known/uhabits-server').expect(200);
    expect(res.body).toEqual({ apiVersions: ['v1'], version: 'dev' });
    const spec = await request(app).get('/openapi.json').expect(200);
    expect(spec.body.paths['/.well-known/uhabits-server'].get.deprecated).toBe(true);
  });

  it('serves the docs and the spec without auth', async () => {
    const { app } = createHarness();
    await request(app).get('/').expect(302).expect('Location', '/docs');
    const docs = await request(app).get('/docs/').expect(200);
    expect(docs.text).toContain('swagger');
    const spec = await request(app).get('/openapi.json').expect(200);
    expect(spec.body.openapi).toBe('3.1.0');
  });

  it('answers unknown routes with a JSON 404', async () => {
    const { app } = createHarness();
    const res = await request(app).get('/api/v1/nope').expect(404);
    expect(res.body).toEqual({ error: 'Route not found' });
  });
});

describe('BASE_PATH', () => {
  it('mounts everything below the base path', async () => {
    const { app } = createHarness({ BASE_PATH: '/habits/' });
    await request(app).get('/habits/health').expect(200);
    await request(app).get('/habits/.well-known/improvemess-habits-server').expect(200);
    await request(app).get('/habits').expect(302).expect('Location', '/habits/docs');
    const spec = await request(app).get('/habits/openapi.json').expect(200);
    expect(spec.body.servers).toEqual([{ url: '/habits' }]);
    await request(app).get('/health').expect(404);
    await request(app).post('/api/v1/owners').send({}).expect(404);
  });

  it('honours X-Forwarded-Proto behind a trusted proxy', async () => {
    const { app } = createHarness({ TRUST_PROXY: '1' });
    const server = 'https://habits.improvemess.com';
    const keys = newKeys();
    const identity = await request(app)
      .post('/api/v1/identities')
      .set('Host', 'habits.improvemess.com')
      .set('X-Forwarded-Proto', 'https')
      .send(registrationBody(keys, { server }))
      .expect(201);
    expect(identity.body.identityId).toBeDefined();
  });
});

describe('GET /.well-known/assetlinks.json', () => {
  // obviously fake fingerprints, only their shape matters
  const first = Array<string>(32).fill('aa').join(':');
  const second = Array<string>(32).fill('BB').join(':');

  it('does not exist without ANDROID_APP_LINKS', async () => {
    const { app } = createHarness();
    await request(app).get('/.well-known/assetlinks.json').expect(404);
  });

  it('lists the configured apps with their fingerprints', async () => {
    const { app } = createHarness({
      ANDROID_APP_LINKS: `org.example.app:${first}, org.example.app:${second},org.example.app.debug:${second}`,
    });
    const res = await request(app)
      .get('/.well-known/assetlinks.json')
      .expect('Content-Type', /application\/json/)
      .expect(200);
    const target = (name: string, fingerprints: string[]): object => ({
      relation: ['delegate_permission/common.handle_all_urls'],
      target: {
        namespace: 'android_app',
        package_name: name,
        sha256_cert_fingerprints: fingerprints,
      },
    });
    expect(res.body).toEqual([
      target('org.example.app', [first.toUpperCase(), second]),
      target('org.example.app.debug', [second]),
    ]);
  });

  it.each(['org.example.app', 'org.example.app:AA:BB', `noDots:${second}`])(
    'refuses to start with %s',
    (value) => {
      expect(() => createHarness({ ANDROID_APP_LINKS: value })).toThrow('ANDROID_APP_LINKS');
    },
  );
});
