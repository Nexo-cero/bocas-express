const sqlite3 = require('sqlite3').verbose();
const fs = require('fs');
const DB_FILE = './test_db.sqlite';

if (fs.existsSync(DB_FILE)) fs.unlinkSync(DB_FILE);
const db = new sqlite3.Database(DB_FILE);

const tables = [
    `CREATE TABLE IF NOT EXISTS users (
        id           INTEGER PRIMARY KEY AUTOINCREMENT,
        email        TEXT    UNIQUE NOT NULL,
        password     TEXT    NOT NULL,
        name         TEXT    NOT NULL,
        role         TEXT    DEFAULT NULL,
        is_verified  INTEGER DEFAULT 0,
        status       TEXT    DEFAULT 'available',
        avatar_url   TEXT    DEFAULT NULL,
        created_at   TEXT    DEFAULT (datetime('now'))
    )`,
    `CREATE TABLE IF NOT EXISTS worker_profiles (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id     INTEGER UNIQUE NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        full_name   TEXT NOT NULL,
        cedula      TEXT DEFAULT NULL,
        university  TEXT NOT NULL,
        degree      TEXT NOT NULL,
        work_type   TEXT NOT NULL,
        bio         TEXT DEFAULT NULL,
        location    TEXT NOT NULL,
        facebook    TEXT DEFAULT NULL,
        instagram   TEXT DEFAULT NULL,
        whatsapp    TEXT DEFAULT NULL,
        updated_at  TEXT DEFAULT (datetime('now'))
    )`
];

let i = 0;
function runNext() {
    if (i >= tables.length) {
        console.log('All tables created successfully');
        db.close();
        fs.unlinkSync(DB_FILE);
        return;
    }
    const sql = tables[i++];
    console.log(`Running table ${i}...`);
    db.run(sql, function(err) {
        if (err) {
            console.error(`Error creating table ${i}:`, err.message);
            console.error('SQL:', sql.substring(0, 100));
            db.close();
            return;
        }
        runNext();
    });
}
runNext();
