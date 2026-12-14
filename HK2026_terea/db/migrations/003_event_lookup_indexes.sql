-- Keep the timestamp and the lookup indexes used by forensic search.
-- These three starter indexes have no query path in the API or the exporters.
DROP INDEX IF EXISTS events_subject;
DROP INDEX IF EXISTS events_action;
DROP INDEX IF EXISTS events_event_type;
