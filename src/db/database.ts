import { existsSync, mkdirSync, renameSync } from 'node:fs';
import { basename, dirname, join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { migrations } from './migrations.js';

export type Database = DatabaseSync;

const DATABASE_FILE = 'habits.db';

/** Default file name before the rename to Improvemess Habits. */
const LEGACY_DATABASE_FILE = 'uhabits.db';

/** SQLite keeps these next to the database in WAL mode; they move with it. */
const SQLITE_SIDE_FILES = ['', '-wal', '-shm'];

/**
 * Renames a legacy `uhabits.db` (and its WAL files) in the same directory to
 * `habits.db` if `path` is the new default name and does not exist yet, so
 * installations that relied on the old default keep their data.
 */
export function migrateLegacyDatabaseFile(path: string): boolean {
  if (basename(path) !== DATABASE_FILE || existsSync(path)) return false;
  const legacy = join(dirname(path), LEGACY_DATABASE_FILE);
  if (!existsSync(legacy)) return false;
  for (const suffix of SQLITE_SIDE_FILES) {
    if (existsSync(legacy + suffix)) renameSync(legacy + suffix, path + suffix);
  }
  console.log(`Renamed database ${legacy} to ${path}`);
  return true;
}

/**
 * Opens (and creates, if needed) the SQLite database and brings its schema up
 * to date. Pass `':memory:'` for a throw-away database in tests.
 */
export function openDatabase(path: string): Database {
  if (path !== ':memory:') {
    mkdirSync(dirname(path), { recursive: true });
    migrateLegacyDatabaseFile(path);
  }
  const db = new DatabaseSync(path);
  db.exec('PRAGMA journal_mode = WAL');
  db.exec('PRAGMA foreign_keys = ON');
  db.exec('PRAGMA busy_timeout = 5000');
  migrate(db);
  return db;
}

export function schemaVersion(db: Database): number {
  const row = db.prepare('PRAGMA user_version').get() as { user_version: number };
  return row.user_version;
}

function migrate(db: Database): void {
  const current = schemaVersion(db);
  if (current > migrations.length) {
    throw new Error(
      `Database schema version ${current} is newer than this server (${migrations.length})`,
    );
  }
  for (let version = current; version < migrations.length; version++) {
    transaction(db, () => {
      db.exec(migrations[version] ?? '');
      db.exec(`PRAGMA user_version = ${version + 1}`);
    });
  }
}

/** Runs `fn` inside a transaction; rolls back if it throws. */
export function transaction<T>(db: Database, fn: () => T): T {
  db.exec('BEGIN IMMEDIATE');
  try {
    const result = fn();
    db.exec('COMMIT');
    return result;
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }
}
