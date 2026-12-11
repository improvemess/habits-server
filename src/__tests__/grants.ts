import { randomBytes } from 'node:crypto';
import { type Application } from 'express';
import request from 'supertest';
import { grantSignatureMessage } from '../crypto/identity-crypto.js';
import { befriend, type Friendship, type TestPerson } from './friends.js';
import { type Owner, bearer, createOwner, createShare } from './harness.js';
import {
  TEST_SERVER,
  auth,
  login,
  registerIdentity,
  signText,
  type TestIdentity,
} from './identity.js';

/** A sharer: an owner with a share, bound to a person who is friends with the recipient. */
export interface Sharer {
  owner: Owner;
  shareId: string;
  person: TestPerson;
  friend: TestPerson;
  friendship: Friendship;
}

/** The sharer (person bound to an owner) befriends a recipient. */
export async function setupSharer(app: Application): Promise<Sharer> {
  const owner = await createOwner(app);
  const shareId = await createShare(app, owner);
  const identity = await registerIdentity(app, { deviceToken: owner.deviceToken });
  const person: TestPerson = { identity, token: await login(app, identity) };
  const friendIdentity = await registerIdentity(app);
  const friend: TestPerson = { identity: friendIdentity, token: await login(app, friendIdentity) };
  const friendship = await befriend(app, person, friend);
  return { owner, shareId, person, friend, friendship };
}

/** 92 random bytes in the shape of a sealed grant; the server cannot tell it from a real one. */
export const fakeGrant = (): string => `g1.${randomBytes(92).toString('base64url')}`;

export interface GrantBodyOptions {
  shareId: string;
  keyRevision?: number;
  sender: TestIdentity;
  recipients: TestIdentity[];
  server?: string;
}

/** The request body of `POST /friendships/{id}/grants`, signed like a real client would. */
export function grantBody(options: GrantBodyOptions): Record<string, unknown> {
  const keyRevision = options.keyRevision ?? 1;
  return {
    shareId: options.shareId,
    keyRevision,
    senderIdentityId: options.sender.identityId,
    grants: options.recipients.map((recipient) => {
      const grant = fakeGrant();
      return {
        identityId: recipient.identityId,
        grant,
        signature: signText(
          options.sender.keys,
          grantSignatureMessage(
            options.server ?? TEST_SERVER,
            options.shareId,
            keyRevision,
            options.sender.fingerprint,
            recipient.fingerprint,
            grant,
          ),
        ),
      };
    }),
  };
}

/** Uploads one grant for the friend of the sharer; returns its id. */
export async function sendGrant(
  app: Application,
  sharer: Sharer,
  keyRevision = 1,
): Promise<string> {
  const res = await request(app)
    .post(`/api/v1/friendships/${sharer.friendship.friendshipId}/grants`)
    .set('Authorization', bearer(sharer.owner.deviceToken))
    .send(
      grantBody({
        shareId: sharer.shareId,
        keyRevision,
        sender: sharer.person.identity,
        recipients: [sharer.friend.identity],
      }),
    )
    .expect(201);
  return (res.body.grants as { grantId: string }[])[0]?.grantId ?? '';
}

export const redeemGrant = (app: Application, friend: TestPerson, grantId: string): request.Test =>
  request(app)
    .post(`/api/v1/inbox/${grantId}/redeem`)
    .set(...auth(friend.token))
    .send({});
