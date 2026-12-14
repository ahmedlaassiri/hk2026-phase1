ALTER TABLE custody ADD COLUMN batch_id_original text;
ALTER TABLE custody ADD COLUMN object_sha256 text;
ALTER TABLE custody ADD COLUMN leaf_hashes text[];

CREATE TABLE archive_jobs (
    batch_id uuid PRIMARY KEY REFERENCES custody(batch_id),
    body bytea NOT NULL,
    pending text[] NOT NULL DEFAULT ARRAY['n1', 'n2', 'n3']::text[],
    queued_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX archive_jobs_queued_at ON archive_jobs (queued_at);

CREATE INDEX events_dst_ip ON events (dst_ip_pseudo, received_at DESC);
CREATE INDEX events_leaf_hash ON events (leaf_hash, received_at DESC);
