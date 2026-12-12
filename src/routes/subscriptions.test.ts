import request from 'supertest';
import { describe, expect, it } from 'vitest';
import {
  DAY,
  addInviteReader,
  bearer,
  createHarness,
  createOwner,
  createShare,
} from '../__tests__/harness.js';
import { runCleanup } from '../services/cleanup.js';

describe('readers from earlier invite links', () => {
  it('can still read the share and cancel their subscription', async () => {
    const { app } = createHarness();
    const owner = await createOwner(app);
    const shareId = await createShare(app, owner);
    const reader = addInviteReader(app, shareId);
    const auth = bearer(reader.readerToken);

    await request(app).get(`/api/v1/shares/${shareId}`).set('Authorization', auth).expect(200);
    await request(app).delete('/api/v1/subscriptions/self').set('Authorization', auth).expect(204);
    await request(app).get(`/api/v1/shares/${shareId}`).set('Authorization', auth).expect(401);
  });

  it('can still be listed and revoked by the owner', async () => {
    const { app } = createHarness();
    const owner = await createOwner(app);
    const shareId = await createShare(app, owner);
    const reader = addInviteReader(app, shareId);
    const auth = bearer(owner.deviceToken);

    const list = await request(app)
      .get(`/api/v1/shares/${shareId}/readers`)
      .set('Authorization', auth)
      .expect(200);
    expect(list.body.readers).toMatchObject([{ readerId: reader.readerId, source: 'invite' }]);

    await request(app)
      .delete(`/api/v1/shares/${shareId}/readers/${reader.readerId}`)
      .set('Authorization', auth)
      .expect(204);
    const res = await request(app)
      .get(`/api/v1/shares/${shareId}`)
      .set('Authorization', bearer(reader.readerToken))
      .expect(401);
    expect(res.body.code).toBe('access_revoked');
  });
});

describe('removed invite links', () => {
  it('serves neither invite creation, redemption nor the landing page', async () => {
    const { app } = createHarness();
    const owner = await createOwner(app);
    const shareId = await createShare(app, owner);

    await request(app)
      .post(`/api/v1/shares/${shareId}/invites`)
      .set('Authorization', bearer(owner.deviceToken))
      .expect(404);
    await request(app).post('/api/v1/invites/abc/redeem').send({}).expect(404);
    await request(app).get('/invite/abc').expect(404);
  });

  it('does not block the deletion of a share that still has invite rows', async () => {
    const { app, db, services, config, now, advance } = createHarness();
    const owner = await createOwner(app);
    const shareId = await createShare(app, owner);
    db.prepare(
      'INSERT INTO invites (code_hash, share_id, created_at, expires_at) VALUES (?, ?, ?, ?)',
    ).run('hash', shareId, now(), now() + DAY);
    await request(app)
      .delete(`/api/v1/shares/${shareId}`)
      .set('Authorization', bearer(owner.deviceToken))
      .expect(204);

    advance(config.retention.tombstone);

    expect(runCleanup(db, services.shares, config.retention, now()).tombstonesDeleted).toBe(1);
    expect(db.prepare('SELECT count(*) AS n FROM invites').get()).toEqual({ n: 0 });
  });
});
