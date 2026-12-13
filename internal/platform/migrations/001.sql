-- Only the dedicated non-superuser owner may change membership or DDL.
CREATE TABLE krino.members (
 login name PRIMARY KEY,
 tenant text NOT NULL CHECK (tenant ~ '^[a-z][a-z0-9_-]{0,47}$'),
 kind text NOT NULL CHECK (kind IN ('manager','worker','reader'))
);
CREATE FUNCTION krino.scope() RETURNS text LANGUAGE sql STABLE SECURITY DEFINER
 SET search_path=pg_catalog,pg_temp AS $$
 SELECT tenant FROM krino.members WHERE login=session_user
$$;
CREATE FUNCTION krino.require_kind(allowed text[]) RETURNS void LANGUAGE plpgsql STABLE SECURITY DEFINER
 SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM krino.members WHERE login=session_user AND kind=ANY(allowed)) THEN
   RAISE EXCEPTION 'principal denied' USING ERRCODE='42501';
 END IF;
END $$;

CREATE TABLE krino.workers (
 tenant text NOT NULL DEFAULT krino.scope(),
 login name NOT NULL,
 instance uuid NOT NULL,
 cpu int NOT NULL CHECK(cpu BETWEEN 1 AND 1024000),
 memory int NOT NULL CHECK(memory BETWEEN 1 AND 4194304),
 scratch int NOT NULL CHECK(scratch BETWEEN 0 AND 4194304),
 heartbeat timestamptz NOT NULL,
 draining boolean NOT NULL DEFAULT false,
 PRIMARY KEY(tenant,login)
);
CREATE TABLE krino.jobs (
 tenant text NOT NULL DEFAULT krino.scope(),
 id uuid NOT NULL DEFAULT gen_random_uuid(),
 created timestamptz NOT NULL DEFAULT clock_timestamp(),
 available timestamptz NOT NULL DEFAULT clock_timestamp(),
 deadline timestamptz NOT NULL,
 input bytea NOT NULL CHECK(octet_length(input) BETWEEN 1 AND 4194304),
 digest bytea GENERATED ALWAYS AS (sha256(input)) STORED,
 format text NOT NULL CHECK(format IN ('snapshot','results')),
 revision text NOT NULL CHECK(revision ~ '^[0-9a-f]{64}$'),
 cpu int NOT NULL CHECK(cpu BETWEEN 1 AND 1024000),
 memory int NOT NULL CHECK(memory BETWEEN 1 AND 4194304),
 scratch int NOT NULL CHECK(scratch BETWEEN 0 AND 4194304),
 attempts int NOT NULL DEFAULT 0,
 max_attempts int NOT NULL CHECK(max_attempts BETWEEN 1 AND 8),
 state text NOT NULL DEFAULT 'queued' CHECK(state IN ('queued','running','failed','timed_out','cancelled','complete','partial')),
 worker name,
 lease uuid,
 expires timestamptz,
 finished timestamptz,
 PRIMARY KEY(tenant,id),
 CHECK ((state='running') = (worker IS NOT NULL AND lease IS NOT NULL AND expires IS NOT NULL)),
 CHECK ((state IN ('queued','running')) = (finished IS NULL))
);
CREATE INDEX pending ON krino.jobs(tenant,available,created) WHERE state='queued';
CREATE INDEX expiry ON krino.jobs(tenant,deadline,expires) WHERE state IN ('queued','running');
CREATE UNIQUE INDEX one_active ON krino.jobs(tenant,worker) WHERE state='running';
CREATE INDEX reuse ON krino.jobs(tenant,digest,format,revision,finished) WHERE state='complete';

CREATE TABLE krino.assessments (
 tenant text NOT NULL DEFAULT krino.scope(),
 job uuid NOT NULL,
 snapshot bytea NOT NULL CHECK(octet_length(snapshot) BETWEEN 1 AND 4194304),
 digest bytea GENERATED ALWAYS AS (sha256(snapshot)) STORED,
 captured timestamptz NOT NULL,
 gaps int NOT NULL CHECK(gaps>=0),
 findings int NOT NULL CHECK(findings>=0),
 PRIMARY KEY(tenant,job), FOREIGN KEY(tenant,job) REFERENCES krino.jobs(tenant,id)
);
CREATE TABLE krino.inventory (
 tenant text NOT NULL DEFAULT krino.scope(),
 job uuid NOT NULL,
 asset text NOT NULL,
 application text NOT NULL,
 kind text NOT NULL,
 PRIMARY KEY(tenant,job,asset), FOREIGN KEY(tenant,job) REFERENCES krino.assessments(tenant,job),
 CHECK (octet_length(asset) BETWEEN 1 AND 256 AND octet_length(application) BETWEEN 1 AND 256 AND octet_length(kind) BETWEEN 1 AND 256)
);
CREATE INDEX by_workload ON krino.inventory(tenant,asset,job);
CREATE TABLE krino.audit (
 tenant text NOT NULL DEFAULT krino.scope(),
 seq bigint GENERATED ALWAYS AS IDENTITY,
 occurred timestamptz NOT NULL DEFAULT clock_timestamp(),
 actor name NOT NULL DEFAULT session_user,
 job uuid,
 action text NOT NULL,
 PRIMARY KEY(tenant,seq)
);
DO $$
DECLARE t text;
BEGIN
 FOREACH t IN ARRAY ARRAY['workers','jobs','assessments','inventory','audit'] LOOP
   EXECUTE format('ALTER TABLE krino.%I ENABLE ROW LEVEL SECURITY',t);
   EXECUTE format('ALTER TABLE krino.%I FORCE ROW LEVEL SECURITY',t);
   EXECUTE format('CREATE POLICY tenant_only ON krino.%I USING (tenant=krino.scope()) WITH CHECK (tenant=krino.scope())',t);
 END LOOP;
END $$;
CREATE FUNCTION krino.log_state() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF TG_OP='INSERT' OR NEW.state IS DISTINCT FROM OLD.state THEN
   INSERT INTO krino.audit(job,action) VALUES(NEW.id,NEW.state);
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER job_transition AFTER INSERT OR UPDATE OF state ON krino.jobs FOR EACH ROW EXECUTE FUNCTION krino.log_state();
