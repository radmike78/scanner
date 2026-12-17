-- A profile is an immutable local processing preference, never an authority.
ALTER TABLE krino.jobs DROP CONSTRAINT jobs_format_check;
ALTER TABLE krino.jobs ADD CONSTRAINT jobs_format_check CHECK(format IN ('snapshot','results','profiled'));
CREATE TABLE krino.preferences(
 tenant text NOT NULL DEFAULT krino.scope(),
 id text NOT NULL CHECK (id ~ '^[a-z][a-z0-9_-]{0,47}$'),
 body bytea NOT NULL CHECK(octet_length(body) BETWEEN 1 AND 4096),
 PRIMARY KEY(tenant,id)
);
CREATE TABLE krino.catalogs(
 tenant text NOT NULL DEFAULT krino.scope(),
 id text NOT NULL CHECK (id ~ '^[a-z][a-z0-9_-]{0,47}$'),
 seq bigint GENERATED ALWAYS AS IDENTITY,
 recorded timestamptz NOT NULL DEFAULT clock_timestamp(),
 due timestamptz NOT NULL,
 body jsonb NOT NULL CHECK(octet_length(body::text)<=262144),
 PRIMARY KEY(tenant,id,seq)
);
ALTER TABLE krino.preferences ENABLE ROW LEVEL SECURITY;
ALTER TABLE krino.preferences FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_only ON krino.preferences USING(tenant=krino.scope()) WITH CHECK(tenant=krino.scope());
ALTER TABLE krino.catalogs ENABLE ROW LEVEL SECURITY;
ALTER TABLE krino.catalogs FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_only ON krino.catalogs USING(tenant=krino.scope()) WITH CHECK(tenant=krino.scope());

CREATE FUNCTION krino.save_profile(k text,v bytea) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 PERFORM krino.require_kind(ARRAY['manager']);
 PERFORM pg_advisory_xact_lock(118012,hashtext(krino.scope()));
 IF (SELECT count(*) FROM krino.preferences)>=64 THEN RAISE EXCEPTION 'profile quota'; END IF;
 INSERT INTO krino.preferences(id,body) VALUES(k,v);
END $$;
CREATE FUNCTION krino.profiles() RETURNS TABLE(k text,v bytea) LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 PERFORM krino.require_kind(ARRAY['manager','reader']);
 RETURN QUERY SELECT id,body FROM krino.preferences ORDER BY id;
END $$;

CREATE FUNCTION krino.poll_registry(k text,authority text) RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE prior krino.catalogs;
BEGIN
 PERFORM krino.require_kind(ARRAY['manager']);
 IF NOT pg_try_advisory_xact_lock(118019,hashtext(krino.scope()||':'||k)) THEN RETURN false; END IF;
 SELECT * INTO prior FROM krino.catalogs WHERE id=k ORDER BY seq DESC LIMIT 1;
 IF FOUND AND prior.body->>'host' IS DISTINCT FROM authority THEN RAISE EXCEPTION 'connection changed'; END IF;
 RETURN prior.seq IS NULL OR prior.due<=clock_timestamp();
END $$;
CREATE FUNCTION krino.record_registry(k text,period int,v jsonb) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 PERFORM krino.require_kind(ARRAY['manager']);
 PERFORM pg_advisory_xact_lock(118020,hashtext(krino.scope()));
 IF period NOT BETWEEN 60 AND 86400 OR v->>'id' IS DISTINCT FROM k OR v->>'host' IS NULL
    OR NOT krino.poll_registry(k,v->>'host') THEN RAISE EXCEPTION 'invalid capture'; END IF;
 IF NOT EXISTS(SELECT FROM krino.catalogs WHERE id=k) AND (SELECT count(DISTINCT id) FROM krino.catalogs)>=16 THEN RAISE EXCEPTION 'registry quota'; END IF;
 INSERT INTO krino.catalogs(id,due,body) VALUES(k,clock_timestamp()+make_interval(secs=>period),v);
 DELETE FROM krino.catalogs WHERE id=k AND seq IN (SELECT seq FROM krino.catalogs WHERE id=k ORDER BY seq DESC OFFSET 32);
END $$;
CREATE FUNCTION krino.registry_history(k text) RETURNS SETOF jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 PERFORM krino.require_kind(ARRAY['manager','reader']);
 RETURN QUERY SELECT jsonb_build_object('seq',seq,'at',recorded,'due',due,'data',body) FROM
  (SELECT DISTINCT ON(id,CASE WHEN k='' THEN 0 ELSE seq END) * FROM krino.catalogs WHERE k='' OR id=k
   ORDER BY id,CASE WHEN k='' THEN 0 ELSE seq END,seq DESC) entries ORDER BY seq DESC;
END $$;
-- Coalesce only simultaneous, byte-identical profiled imports. Historical
-- unsigned reports are never a cache authority.
CREATE FUNCTION krino.submit_profile(body bytea,rev text,cores int,mem int,lifespan int)
RETURNS TABLE(job uuid,cached boolean) LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE active uuid;
BEGIN
 PERFORM krino.require_kind(ARRAY['manager']);
 PERFORM pg_advisory_xact_lock(118012,hashtext(krino.scope()));
 SELECT id INTO active FROM krino.jobs WHERE digest=sha256(body) AND format='profiled' AND revision=rev AND state IN ('queued','running') LIMIT 1;
 IF FOUND THEN RETURN QUERY SELECT active,false; RETURN; END IF;
 RETURN QUERY SELECT * FROM krino.submit(body,'profiled',rev,cores,mem,0,lifespan,3,0);
END $$;
-- Bind a job once, including submissions made directly through the SQL API.
ALTER TABLE krino.jobs ADD COLUMN profile_id text;
ALTER TABLE krino.jobs ADD FOREIGN KEY (tenant,profile_id) REFERENCES krino.preferences(tenant,id);
CREATE FUNCTION krino.bind_profile() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
DECLARE header bytea;
BEGIN
 header:=substring(NEW.input FROM 1 FOR 4097);
 SELECT id INTO STRICT NEW.profile_id FROM krino.preferences
 WHERE body=substring(header FROM 1 FOR position(decode('0a','hex') IN header)-1)
 AND NEW.cpu=(convert_from(body,'UTF8')::jsonb->>'cpu')::int
 AND NEW.memory=(convert_from(body,'UTF8')::jsonb->>'memory')::int;
 RETURN NEW;
END $$;
CREATE TRIGGER bind_profile BEFORE INSERT ON krino.jobs FOR EACH ROW WHEN (NEW.format='profiled') EXECUTE FUNCTION krino.bind_profile();

-- A timer supplies a fresh external export. Advance the watermark and submit
-- atomically. Failed or cancelled jobs require explicit manual retry.
CREATE TABLE krino.report_polls(
 tenant text NOT NULL DEFAULT krino.scope(),
 profile text NOT NULL, due timestamptz NOT NULL, captured timestamptz NOT NULL,
 PRIMARY KEY(tenant,profile), FOREIGN KEY(tenant,profile) REFERENCES krino.preferences(tenant,id)
);
ALTER TABLE krino.report_polls ENABLE ROW LEVEL SECURITY;
ALTER TABLE krino.report_polls FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_only ON krino.report_polls USING(tenant=krino.scope()) WITH CHECK(tenant=krino.scope());
CREATE FUNCTION krino.poll_profile(k text,period int,observed timestamptz,body bytea,rev text,cores int,mem int,lifespan int)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE prior krino.report_polls; j uuid; stamp timestamptz;
BEGIN
 PERFORM krino.require_kind(ARRAY['manager']);
 IF period NOT BETWEEN 60 AND 86400 OR observed IS NULL THEN RAISE EXCEPTION 'invalid schedule'; END IF;
 PERFORM pg_advisory_xact_lock(118012,hashtext(krino.scope()));
 stamp:=clock_timestamp();
 IF observed>stamp OR observed<stamp-interval '24 hours' THEN RETURN 'outdated'; END IF;
 SELECT * INTO prior FROM krino.report_polls WHERE profile=k;
 IF prior.due>stamp THEN RETURN 'not_due'; END IF;
 IF observed<prior.captured THEN RETURN 'outdated'; END IF;
 IF observed=prior.captured THEN RETURN 'unchanged'; END IF;
 SELECT job INTO STRICT j FROM krino.submit_profile(body,rev,cores,mem,lifespan);
 IF NOT EXISTS(SELECT FROM krino.jobs WHERE id=j AND profile_id=k) THEN RAISE EXCEPTION 'profile mismatch'; END IF;
 INSERT INTO krino.report_polls(profile,due,captured) VALUES(k,stamp+make_interval(secs=>period),observed)
 ON CONFLICT(tenant,profile) DO UPDATE SET due=excluded.due,captured=excluded.captured;
 RETURN j::text;
END $$;
DO $$
DECLARE m record;
BEGIN
 FOR m IN SELECT login,kind FROM krino.members JOIN pg_catalog.pg_roles ON rolname=login WHERE kind IN ('manager','reader') LOOP
  EXECUTE format('GRANT EXECUTE ON FUNCTION krino.profiles(),krino.registry_history(text) TO %I',m.login);
  IF m.kind='manager' THEN
   EXECUTE format('GRANT EXECUTE ON FUNCTION krino.save_profile(text,bytea),krino.poll_registry(text,text),krino.record_registry(text,int,jsonb),krino.submit_profile(bytea,text,int,int,int),krino.poll_profile(text,int,timestamptz,bytea,text,int,int,int) TO %I',m.login);
  END IF;
 END LOOP;
END $$;

-- Display a preference only when the saved bytes match the immutable header.
CREATE OR REPLACE FUNCTION krino.history() RETURNS SETOF jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 PERFORM krino.require_kind(ARRAY['manager','reader']);
 RETURN QUERY SELECT jsonb_build_object('id',j.id,'created',j.created,'state',j.state,'attempts',j.attempts,
 'deadline',j.deadline,'finished',j.finished,'revision',j.revision,'gaps',a.gaps,'instances',a.findings,'captured',a.captured,'profile_id',j.profile_id)
 FROM (SELECT * FROM krino.jobs ORDER BY created DESC,id LIMIT 256) j
 LEFT JOIN krino.assessments a ON j.id=a.job
 ORDER BY j.created DESC,j.id;
END $$;
