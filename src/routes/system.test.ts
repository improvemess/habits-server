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
    expect(res.body).toEqual({ apiVersions: ['v1'], version: 'dev', features: ['friends-v1'] });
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
