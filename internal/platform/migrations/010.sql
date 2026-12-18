-- Durable requests precede ordinary report processing. The management role
-- cannot turn an unlinked import into a worker run by supplying a digest.
CREATE TABLE krino.scan_work(
 tenant text NOT NULL DEFAULT krino.scope(), id uuid NOT NULL DEFAULT gen_random_uuid(),
 actor name NOT NULL DEFAULT session_user, owner_key text NOT NULL CHECK(owner_key ~ '^[a-f0-9]{64}$'),
 request jsonb NOT NULL CHECK(octet_length(request::text)<=65536),
 created timestamptz NOT NULL DEFAULT clock_timestamp(), available timestamptz NOT NULL, deadline timestamptz NOT NULL,
 state text NOT NULL DEFAULT 'queued' CHECK(state IN ('queued','running','failed','timed_out','blocked','cancelled','submitted')),
 attempts int NOT NULL DEFAULT 0 CHECK(attempts BETWEEN 0 AND 2), token uuid, expires timestamptz,
 engines jsonb NOT NULL DEFAULT '{}' CHECK(octet_length(engines::text)<=1024), job uuid,
 PRIMARY KEY(tenant,id), UNIQUE(tenant,job), FOREIGN KEY(tenant,job) REFERENCES krino.jobs(tenant,id),
 CHECK ((state='submitted')=(job IS NOT NULL)),
 CHECK ((state='running')=(token IS NOT NULL AND expires IS NOT NULL))
);
CREATE UNIQUE INDEX scan_one_worker ON krino.scan_work(tenant) WHERE state='running';
CREATE UNIQUE INDEX scan_active ON krino.scan_work(tenant,(request->'selection'->'image'->>'digest'))
 WHERE state IN ('queued','running');
ALTER TABLE krino.scan_work ENABLE ROW LEVEL SECURITY;
ALTER TABLE krino.scan_work FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_only ON krino.scan_work USING(tenant=krino.scope()) WITH CHECK(tenant=krino.scope());

-- An exact capture is a requirement for association, never pull permission.
CREATE FUNCTION krino.scan_scope(req jsonb) RETURNS boolean LANGUAGE sql VOLATILE SECURITY INVOKER
 SET search_path=pg_catalog,pg_temp AS $$
 SELECT current_setting('transaction_isolation')='read committed' AND NOT EXISTS (
  SELECT FROM jsonb_array_elements(req->'links') ref
  WHERE NOT EXISTS (
   SELECT FROM (SELECT * FROM krino.catalogs WHERE id=ref->>'registry' ORDER BY seq DESC LIMIT 1) c,
    jsonb_array_elements(c.body->'repositories') r, jsonb_array_elements(r->'images') i
   WHERE c.seq::text=ref->>'capture' AND c.recorded<=clock_timestamp() AND c.due>clock_timestamp()
    AND c.body->>'state'='connected' AND c.body->>'host'=ref->>'authority'
    AND r->>'state'='connected' AND r->>'name'=ref->>'repository' AND i=ref->'image'
    AND i->>'digest'=req#>>'{selection,image,digest}' AND i->>'platform'=req#>>'{selection,image,platform}'))
$$;

CREATE FUNCTION krino.enqueue_scans(owner_id text, items jsonb, delay int, until_at timestamptz)
RETURNS SETOF uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE item jsonb; new_id uuid; due timestamptz; n int;
BEGIN
 PERFORM krino.require_kind(ARRAY['manager']);
 PERFORM pg_advisory_xact_lock(118012,hashtext(krino.scope()));
 PERFORM pg_advisory_xact_lock(118020,hashtext(krino.scope()));
 n:=jsonb_array_length(items);
 due:=clock_timestamp()+make_interval(secs=>delay);
 DELETE FROM krino.scan_work WHERE state IN ('cancelled','blocked','timed_out','failed') AND created<clock_timestamp()-interval '1 day';
 IF n NOT BETWEEN 1 AND 32 OR delay NOT BETWEEN 0 AND 86400 OR due>=until_at OR until_at>clock_timestamp()+interval '24 hours'
 OR (SELECT count(*) FROM krino.jobs)+(SELECT count(*) FROM krino.scan_work WHERE state IN ('queued','running'))+n>48
 OR (SELECT count(*) FROM krino.scan_work)+n>256 THEN RAISE EXCEPTION 'scan quota or time'; END IF;
 FOR item IN SELECT value FROM jsonb_array_elements(items) LOOP
  IF jsonb_array_length(item->'links')>64 OR NOT krino.scan_scope(item) THEN RAISE EXCEPTION 'invalid registry selection'; END IF;
  INSERT INTO krino.scan_work(owner_key,request,available,deadline) VALUES(owner_id,item,due,until_at)
   RETURNING id INTO new_id;
  INSERT INTO krino.audit(action) VALUES('scan_queued:'||new_id);
  RETURN NEXT new_id;
 END LOOP;
END $$;

CREATE FUNCTION krino.claim_scan() RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE q krino.scan_work;
BEGIN
 PERFORM krino.require_kind(ARRAY['manager']);
 IF NOT EXISTS(SELECT FROM krino.scan_work WHERE state IN ('queued','running') AND available<=clock_timestamp()) THEN RETURN NULL; END IF;
 PERFORM pg_advisory_xact_lock(118012,hashtext(krino.scope()));
 UPDATE krino.scan_work SET state=CASE WHEN deadline<=clock_timestamp() THEN 'timed_out'
   WHEN attempts>=2 THEN 'failed' ELSE 'queued' END, token=NULL,expires=NULL
  WHERE state IN ('queued','running') AND (deadline<=clock_timestamp() OR expires<=clock_timestamp());
 IF EXISTS(SELECT FROM krino.scan_work WHERE state='running') THEN RETURN NULL; END IF;
 SELECT * INTO q FROM krino.scan_work WHERE state='queued' AND available<=clock_timestamp() ORDER BY available,created,id LIMIT 1 FOR UPDATE;
 IF NOT FOUND THEN RETURN NULL; END IF;
 IF NOT krino.scan_scope(q.request) THEN
  UPDATE krino.scan_work SET state='blocked' WHERE id=q.id; RETURN NULL;
 END IF;
 UPDATE krino.scan_work SET token=gen_random_uuid(),expires=least(deadline,clock_timestamp()+interval '30 seconds'),
  state='running',attempts=attempts+1,engines='{}' WHERE id=q.id RETURNING * INTO q;
 INSERT INTO krino.audit(action) VALUES('scan_attempt:'||q.id||':'||q.attempts);
 RETURN jsonb_build_object('id',q.id,'token',q.token,'request',q.request);
END $$;

-- Token fencing and atomic handoff prevent duplicate reports after a crash.
CREATE FUNCTION krino.advance_scan(target uuid, fence uuid, next_state text, progress jsonb, payload bytea, rev text)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE q krino.scan_work; report_id uuid; result jsonb;
BEGIN
 PERFORM krino.require_kind(ARRAY['manager']);
 PERFORM pg_advisory_xact_lock(118012,hashtext(krino.scope()));
 SELECT * INTO q FROM krino.scan_work WHERE id=target AND state='running' AND token=fence AND expires>clock_timestamp() FOR UPDATE;
 IF NOT FOUND THEN RETURN false; END IF;
 IF next_state='running' THEN
  UPDATE krino.scan_work SET expires=least(deadline,clock_timestamp()+interval '30 seconds'),engines=coalesce(progress,engines) WHERE id=q.id;
  RETURN true;
 ELSIF next_state='submitted' THEN
  PERFORM pg_advisory_xact_lock(118020,hashtext(krino.scope()));
  result:=convert_from(payload,'UTF8')::jsonb;
  IF NOT krino.scan_scope(q.request) OR clock_timestamp()>=q.deadline THEN next_state:='blocked';
  ELSIF jsonb_array_length(result->'assets') IS DISTINCT FROM 1 OR
   result#>>'{assets,0,id}' IS DISTINCT FROM q.request#>>'{selection,image,digest}' OR
   result#>>'{assets,0,application}' IS DISTINCT FROM q.request#>>'{selection,image,application}' OR
   result#>'{assets,0,expected}' IS DISTINCT FROM q.request#>'{selection,engines}' OR
   EXISTS(SELECT FROM jsonb_array_elements(result#>'{assets,0,runs}') r WHERE r->>'status'='complete'
      OR split_part(r->>'lineage',' ',1) IS DISTINCT FROM q.request#>>'{selection,image,platform}')
   THEN RAISE EXCEPTION 'mismatched scan';
  ELSE
   SELECT job INTO STRICT report_id FROM krino.submit(payload,'snapshot',rev,500,256,0,180,3,0);
  END IF;
 ELSIF next_state='retry' THEN
  next_state:=CASE WHEN q.attempts<2 THEN 'queued' ELSE 'failed' END;
 ELSIF next_state NOT IN ('failed','timed_out','blocked') THEN RETURN false;
 END IF;
 UPDATE krino.scan_work SET state=next_state,job=report_id,engines=coalesce(progress,engines),
  available=clock_timestamp()+interval '5 seconds',token=NULL,expires=NULL WHERE id=q.id;
 INSERT INTO krino.audit(job,action) VALUES(report_id,'scan_'||next_state||':'||q.id);
 RETURN true;
END $$;

CREATE FUNCTION krino.scan_status(owner_id text,target uuid,stop boolean) RETURNS SETOF jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 PERFORM krino.require_kind(ARRAY['manager']);
 IF stop THEN
  UPDATE krino.scan_work SET state='cancelled',token=NULL,expires=NULL WHERE id=target
   AND owner_key=owner_id AND state IN ('queued','running');
  IF NOT FOUND THEN RETURN; END IF;
  INSERT INTO krino.audit(action) VALUES('scan_cancelled:'||target);
 END IF;
 RETURN QUERY SELECT jsonb_build_object('id',id,'selection',request->'selection','state',state,'available',available,
   'created',created,'engines',engines,'job',coalesce(job::text,''),'attempts',attempts)
 FROM krino.scan_work WHERE owner_key=owner_id AND (target IS NULL OR id=target) ORDER BY created DESC LIMIT 256;
END $$;

-- Only fenced worker output can take this path. Keep the original snapshot
-- and the explicit profile/import path intact, including revocation triggers.
CREATE FUNCTION krino.link_scan() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
DECLARE q krino.scan_work; ref jsonb;
BEGIN
 SELECT * INTO q FROM krino.scan_work WHERE job=NEW.id AND state='submitted';
 IF NOT FOUND OR jsonb_array_length(q.request->'links')=0 THEN RETURN NEW; END IF;
 PERFORM pg_advisory_xact_lock(118020,hashtext(krino.scope()));
 IF NOT krino.scan_scope(q.request) OR q.deadline<=clock_timestamp() OR (SELECT count(*) FROM krino.image_links)+jsonb_array_length(q.request->'links')>4096 THEN
  INSERT INTO krino.audit(job,action) VALUES(NEW.id,'scan_link_expired'); RETURN NEW;
 END IF;
 FOR ref IN SELECT value FROM jsonb_array_elements(q.request->'links') LOOP
  INSERT INTO krino.image_links(job,asset,registry,capture,authority,repository,image,profile_hash,source_hash,snapshot_hash,actor,reason)
  SELECT NEW.id,v.asset,ref->>'registry',(ref->>'capture')::bigint,ref->>'authority',ref->>'repository',ref->'image',
    sha256(convert_to(q.request::text,'UTF8')),NEW.digest,a.digest,q.actor,'Approved offline package check. Partial coverage only.'
  FROM krino.assessments a JOIN krino.inventory v ON v.job=a.job
  WHERE a.job=NEW.id AND a.digest=NEW.digest AND v.asset=ref#>>'{image,digest}' AND v.kind='container'
   AND a.gaps>0 AND a.captured<=clock_timestamp();
 END LOOP;
 RETURN NEW;
END $$;
CREATE TRIGGER scan_association AFTER UPDATE OF state ON krino.jobs FOR EACH ROW
 WHEN (NEW.state='partial' AND NEW.format='snapshot') EXECUTE FUNCTION krino.link_scan();

CREATE FUNCTION krino.scan_links() RETURNS SETOF jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 PERFORM krino.require_kind(ARRAY['manager']);
 IF current_setting('transaction_isolation')<>'read committed' THEN RAISE EXCEPTION 'current catalog required'; END IF;
 RETURN QUERY WITH latest AS MATERIALIZED (SELECT DISTINCT ON(id) * FROM krino.catalogs ORDER BY id,seq DESC)
 SELECT jsonb_build_object('version',1,'id',l.id,'job',l.job,'registry',l.registry,'authority',l.authority,
  'repository',l.repository,'capture',l.capture::text,'image',l.image,'actor',l.actor,'at',l.linked,'reason',l.reason,
  'source',encode(l.source_hash,'hex'),'snapshot',encode(l.snapshot_hash,'hex'),'profile','',
  'revision',encode(l.profile_hash,'hex'),'due',c.due,'latest',c.seq::text,
  'current',EXISTS(SELECT FROM jsonb_array_elements(r->'images') i WHERE i=l.image))
 FROM krino.image_links l JOIN latest c ON c.id=l.registry JOIN krino.scan_work q ON q.job=l.job
 JOIN krino.jobs j ON j.id=l.job JOIN krino.assessments a ON a.job=l.job,
 LATERAL jsonb_array_elements(c.body->'repositories') r
 WHERE l.retired IS NULL AND l.linked<=clock_timestamp() AND c.recorded<=clock_timestamp()
 AND c.due>clock_timestamp() AND c.seq>=l.capture AND c.body->>'state'='connected'
 AND c.body->>'host'=l.authority AND r->>'name'=l.repository AND r->>'state'='connected'
 AND l.asset=l.image->>'digest' AND l.snapshot_hash=a.digest AND l.source_hash=j.digest
 AND l.profile_hash=sha256(convert_to(q.request::text,'UTF8')) ORDER BY l.linked DESC,l.id;
END $$;
CREATE FUNCTION krino.scan_pending() RETURNS integer LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 PERFORM krino.require_kind(ARRAY['manager']);
 RETURN (SELECT count(*) FROM krino.scan_work WHERE state IN ('queued','running'));
END $$;
DO $$
DECLARE m record;
BEGIN
 FOR m IN SELECT login FROM krino.members JOIN pg_catalog.pg_roles ON rolname=login WHERE kind='manager' LOOP
  EXECUTE format('GRANT EXECUTE ON FUNCTION krino.enqueue_scans(text,jsonb,int,timestamptz),krino.claim_scan(),krino.advance_scan(uuid,uuid,text,jsonb,bytea,text),krino.scan_status(text,uuid,boolean),krino.scan_links(),krino.scan_pending() TO %I',m.login);
 END LOOP;
END $$;
