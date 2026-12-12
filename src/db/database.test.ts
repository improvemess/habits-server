import { existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { migrateLegacyDatabaseFile, openDatabase, schemaVersion, transaction } from './database.js';
import { migrations } from './migrations.js';

const dirs: string[] = [];
afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

describe('openDatabase', () => {
  it('creates the file and applies all migrations once', () => {
    const dir = mkdtempSync(join(tmpdir(), 'habits-server-'));
    dirs.push(dir);
    const path = join(dir, 'nested', 'test.db');
    const db = openDatabase(path);
    expect(schemaVersion(db)).toBe(migrations.length);
    db.prepare("INSERT INTO owners VALUES ('o', 'h', 1, 1)").run();
    db.close();

    const reopened = openDatabase(path);
    expect(schemaVersion(reopened)).toBe(migrations.length);
    expect(reopened.prepare('SELECT id FROM owners').all()).toEqual([{ id: 'o' }]);
    reopened.close();
  });

  it('refuses a database from a newer server', () => {
    const dir = mkdtempSync(join(tmpdir(), 'habits-server-'));
    dirs.push(dir);
    const path = join(dir, 'test.db');
    const db = openDatabase(path);
    db.exec(`PRAGMA user_version = ${migrations.length + 1}`);
    db.close();
    expect(() => openDatabase(path)).toThrow(/newer than this server/);
  });

  it('enforces foreign keys', () => {
    const db = openDatabase(':memory:');
    expect(() =>
      db
        .prepare(
          "INSERT INTO shares (id, owner_id, meta, revision, created_at, updated_at) VALUES ('s', 'missing', 'm', 1, 1, 1)",
        )
        .run(),
    ).toThrow(/FOREIGN KEY/);
  });
});

describe('emoji verification migration', () => {
  it('upgrades a database with existing friend codes and requests', () => {
    const db = openDatabase(':memory:');
    const upgraded = new DatabaseSync(':memory:');
    const before = migrations.findIndex((migration) => migration.includes('sas_commitment'));
    for (const migration of migrations.slice(0, before)) upgraded.exec(migration);
    upgraded.exec(`
      INSERT INTO identities (id, person_id, x25519_pub, ed25519_pub, fingerprint, created_at, last_used_at)
        VALUES ('i', 'i', 'x', 'e', 'f', 1, 1);
      INSERT INTO friend_codes (id, code_hash, identity_id, created_at, expires_at)
        VALUES ('c', 'h', 'i', 1, 2);
    `);
    for (const migration of migrations.slice(before)) upgraded.exec(migration);
    expect(upgraded.prepare('SELECT id, sas_commitment FROM friend_codes').get()).toEqual({
      id: 'c',
      sas_commitment: null,
    });
    const columns = (database: DatabaseSync): unknown =>
      database.prepare('SELECT name FROM pragma_table_info(?)').all('friend_requests');
    expect(columns(upgraded)).toEqual(columns(db));
    upgraded.close();
    db.close();
  });
});

describe('migrateLegacyDatabaseFile', () => {
  function tempDir(): string {
    const dir = mkdtempSync(join(tmpdir(), 'habits-server-'));
    dirs.push(dir);
    return dir;
  }

  it('moves a legacy database to habits.db and keeps its data', () => {
    const dir = tempDir();
    const legacy = openDatabase(join(dir, 'uhabits.db'));
    legacy.prepare("INSERT INTO owners VALUES ('o', 'h', 1, 1)").run();
    legacy.close();
    vi.spyOn(console, 'log').mockImplementation(() => undefined);

    const db = openDatabase(join(dir, 'habits.db'));

    expect(db.prepare('SELECT id FROM owners').all()).toEqual([{ id: 'o' }]);
    expect(existsSync(join(dir, 'uhabits.db'))).toBe(false);
    db.close();
  });

  it('moves the WAL side files along', () => {
    const dir = tempDir();
    for (const suffix of ['', '-wal', '-shm']) writeFileSync(join(dir, `uhabits.db${suffix}`), '');

    expect(migrateLegacyDatabaseFile(join(dir, 'habits.db'))).toBe(true);

    for (const suffix of ['', '-wal', '-shm']) {
      expect(existsSync(join(dir, `habits.db${suffix}`))).toBe(true);
      expect(existsSync(join(dir, `uhabits.db${suffix}`))).toBe(false);
    }
  });

  it('leaves everything alone if habits.db already exists', () => {
    const dir = tempDir();
    writeFileSync(join(dir, 'habits.db'), '');
    writeFileSync(join(dir, 'uhabits.db'), '');

    expect(migrateLegacyDatabaseFile(join(dir, 'habits.db'))).toBe(false);
    expect(existsSync(join(dir, 'uhabits.db'))).toBe(true);
  });

  it('only applies to the default file name', () => {
    const dir = tempDir();
    writeFileSync(join(dir, 'uhabits.db'), '');

    expect(migrateLegacyDatabaseFile(join(dir, 'custom.db'))).toBe(false);
    expect(migrateLegacyDatabaseFile(join(dir, 'nothing-here', 'habits.db'))).toBe(false);
    expect(existsSync(join(dir, 'uhabits.db'))).toBe(true);
  });
});

describe('transaction', () => {
  it('rolls back when the callback throws', () => {
    const db = openDatabase(':memory:');
    expect(() =>
      transaction(db, () => {
        db.prepare("INSERT INTO owners VALUES ('o', 'h', 1, 1)").run();
        throw new Error('boom');
      }),
    ).toThrow('boom');
    expect(db.prepare('SELECT count(*) AS n FROM owners').get()).toEqual({ n: 0 });
  });
});
