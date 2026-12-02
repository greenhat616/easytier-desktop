CREATE TABLE portal_generations (
    id TEXT PRIMARY KEY NOT NULL,
    generation TEXT NOT NULL,
    master BLOB CHECK (master IS NULL OR length(master) = 32),
    metadata BLOB NOT NULL
);
PRAGMA user_version=2;
