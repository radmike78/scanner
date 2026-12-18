-- A link is an explicit annotation of an already replayable, finished job.
-- Neither the decoder nor a browser catalog is a registry authority.
CREATE TABLE krino.image_links(
 tenant text NOT NULL DEFAULT krino.scope(),
 id uuid NOT NULL DEFAULT gen_random_uuid(),
 job uuid NOT NULL, asset text NOT NULL, registry text NOT NULL,
 capture bigint NOT NULL, authority text NOT NULL, repository text NOT NULL,
 image jsonb NOT NULL CHECK(octet_length(image::text)<=1024),
 profile_hash bytea NOT NULL, source_hash bytea NOT NULL, snapshot_hash bytea NOT NULL,
 actor name NOT NULL DEFAULT session_user,
 linked timestamptz NOT NULL DEFAULT clock_timestamp(),
 reason text NOT NULL CHECK(octet_length(reason) BETWEEN 1 AND 256 AND btrim(reason)<>'' AND reason !~ '[[:cntrl:]]'),
 retired timestamptz,
 PRIMARY KEY(tenant,id),
 FOREIGN KEY(tenant,job,asset) REFERENCES krino.inventory(tenant,job,asset)
);
CREATE UNIQUE INDEX active_image_link ON krino.image_links(tenant,job,registry,repository,(image->>'tag')) WHERE retired IS NULL;
ALTER TABLE krino.image_links ENABLE ROW LEVEL SECURITY;
ALTER TABLE krino.image_links FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_only ON krino.image_links USING(tenant=krino.scope()) WITH CHECK(tenant=krino.scope());

-- Capture pruning cannot discard the selected descriptor. Failed polls
-- and removed permissions retire earlier decisions even after reconnection.
CREATE FUNCTION krino.retire_links() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 UPDATE krino.image_links l SET retired=clock_timestamp()
 WHERE l.registry=NEW.id AND l.retired IS NULL AND
 (NEW.body->>'state' IS DISTINCT FROM 'connected' OR NEW.recorded<l.linked OR
 NOT EXISTS (SELECT FROM jsonb_array_elements(NEW.body->'repositories') r
             WHERE r->>'name'=l.repository AND r->>'state'='connected'));
 RETURN NEW;
END $$;
CREATE TRIGGER retire_links AFTER INSERT ON krino.catalogs FOR EACH ROW EXECUTE FUNCTION krino.retire_links();

CREATE FUNCTION krino.link_image(target uuid, k text, authority_name text, n bigint, repo text, descriptor jsonb, snapshot_id text, profile_key text, why text)
RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE c krino.catalogs; inserted uuid;
BEGIN
 PERFORM krino.require_kind(ARRAY['manager']);
 IF current_setting('transaction_isolation')<>'read committed' THEN RAISE EXCEPTION 'current catalog required'; END IF;
 PERFORM pg_advisory_xact_lock(118020,hashtext(krino.scope()));
 SELECT * INTO STRICT c FROM krino.catalogs WHERE id=k ORDER BY seq DESC LIMIT 1;
 IF c.seq IS DISTINCT FROM n OR c.recorded>clock_timestamp() OR c.due<=clock_timestamp()
 OR c.body->>'host' IS DISTINCT FROM authority_name OR c.body->>'state' IS DISTINCT FROM 'connected'
 OR octet_length(repo)>255 OR octet_length(authority_name)>255
 OR NOT EXISTS(SELECT FROM jsonb_array_elements(c.body->'repositories') r,
       jsonb_array_elements(r->'images') i WHERE r->>'name'=repo AND r->>'state'='connected' AND i=descriptor)
 OR (SELECT count(*) FROM krino.image_links)>=4096 THEN RAISE EXCEPTION 'registry scope denied'; END IF;
 INSERT INTO krino.image_links(job,asset,registry,capture,authority,repository,image,profile_hash,source_hash,snapshot_hash,reason)
 SELECT j.id,v.asset,k,n,authority_name,repo,descriptor,sha256(p.body),j.digest,a.digest,why
 FROM krino.jobs j JOIN krino.inventory v ON v.job=j.id JOIN krino.assessments a ON a.job=j.id
 JOIN krino.preferences p ON j.profile_id=p.id, LATERAL (SELECT convert_from(p.body,'UTF8')::jsonb AS policy) x
 WHERE j.id=target AND j.profile_id=profile_key AND j.format='profiled' AND j.state IN ('partial','complete')
 AND v.kind IN ('container','oci_image') AND v.asset=descriptor->>'digest'
 AND (SELECT count(*) FROM krino.inventory WHERE job=target)=1
 AND encode(a.digest,'hex')=snapshot_id AND a.captured<=clock_timestamp()
 AND NOT EXISTS(
  SELECT FROM jsonb_array_elements(convert_from(a.snapshot,'UTF8')::jsonb->'assets') item,
              jsonb_array_elements(item->'runs') run
  WHERE item->>'id' IS DISTINCT FROM v.asset OR item->>'application' IS DISTINCT FROM v.application
   OR (run->'image'->>'platform' IS NOT NULL AND run->'image'->>'platform' IS DISTINCT FROM descriptor->>'platform')
   OR EXISTS(SELECT FROM jsonb_array_elements(run->'observations') obs
     WHERE obs->'package_scope'->>'platform' IS NOT NULL
       AND obs->'package_scope'->>'platform' IS DISTINCT FROM descriptor->>'platform'))
 AND (policy->'digests' IS NULL OR policy->'digests'=jsonb_build_array(v.asset))
 AND CASE policy->>'scope'
  WHEN 'organization' THEN policy->>'target'=krino.scope()
  WHEN 'registry' THEN policy->>'target'=k
  WHEN 'repository' THEN policy->>'target'=k||'/'||repo
  ELSE false END
 RETURNING id INTO STRICT inserted;
 INSERT INTO krino.audit(job,action) VALUES(target,'image_link:'||inserted);
 RETURN inserted;
END $$;

CREATE FUNCTION krino.image_links_for_review() RETURNS SETOF jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 PERFORM krino.require_kind(ARRAY['manager']);
 IF current_setting('transaction_isolation')<>'read committed' THEN RAISE EXCEPTION 'current catalog required'; END IF;
 RETURN QUERY
 WITH latest AS MATERIALIZED (SELECT DISTINCT ON(id) * FROM krino.catalogs ORDER BY id,seq DESC)
 SELECT jsonb_build_object('version',1,'id',l.id,'job',l.job,'registry',l.registry,'authority',l.authority,
  'repository',l.repository,'capture',l.capture::text,'image',l.image,'actor',l.actor,'at',l.linked,'reason',l.reason,
  'source',encode(l.source_hash,'hex'),'snapshot',encode(l.snapshot_hash,'hex'),'profile',j.profile_id,
  'revision',encode(l.profile_hash,'hex'),'due',c.due,'latest',c.seq::text,
  'current',EXISTS(SELECT FROM jsonb_array_elements(r->'images') i WHERE i=l.image))
 FROM krino.image_links l JOIN latest c ON c.id=l.registry
 JOIN krino.jobs j ON j.id=l.job JOIN krino.preferences p ON p.id=j.profile_id
 JOIN krino.assessments a ON a.job=l.job,
 LATERAL jsonb_array_elements(c.body->'repositories') r
 WHERE l.retired IS NULL AND l.linked<=clock_timestamp() AND c.recorded<=clock_timestamp()
 AND c.due>clock_timestamp() AND c.seq>=l.capture AND c.body->>'state'='connected'
 AND c.body->>'host'=l.authority AND r->>'name'=l.repository AND r->>'state'='connected'
 AND l.asset=l.image->>'digest' AND l.snapshot_hash=a.digest AND l.source_hash=j.digest AND l.profile_hash=sha256(p.body)
 ORDER BY l.linked DESC,l.id;
END $$;
DO $$
DECLARE m record;
BEGIN
 FOR m IN SELECT login FROM krino.members JOIN pg_catalog.pg_roles ON rolname=login WHERE kind='manager' LOOP
 EXECUTE format('GRANT EXECUTE ON FUNCTION krino.link_image(uuid,text,text,bigint,text,jsonb,text,text,text),krino.image_links_for_review() TO %I',m.login);
 END LOOP;
END $$;

-- Check the frozen processing contract before either queue or cache lookup,
-- including callers of the generic submission function and duplicate requests.
CREATE FUNCTION krino.check_budget(payload bytea,rev_id text,cores int,mem int,lifetime int)
RETURNS void LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
DECLARE header bytea; policy jsonb;
BEGIN
 header:=substring(payload FROM 1 FOR 4097);
 SELECT convert_from(body,'UTF8')::jsonb INTO STRICT policy FROM krino.preferences
 WHERE body=substring(header FROM 1 FOR position(decode('0a','hex') IN header)-1)
 AND id=convert_from(body,'UTF8')::jsonb->>'id';
 IF rev_id IS DISTINCT FROM encode(sha256(convert_to('krino.saved-assessment/v1','UTF8')||decode('00','hex')||
 convert_to(encode(sha256(payload),'hex'),'UTF8')),'hex') OR
 (cores,mem,lifetime) IS DISTINCT FROM ((policy->>'cpu')::int,(policy->>'memory')::int,(policy->>'timeout')::int)
 OR cores NOT BETWEEN 250 AND 750 OR mem NOT BETWEEN 128 AND 384 OR lifetime NOT BETWEEN 5 AND 600
 THEN RAISE EXCEPTION 'profile contract mismatch'; END IF;
END $$;
CREATE OR REPLACE FUNCTION krino.submit(body bytea, fmt text, rev text, cores int, mem int, disk int, lifespan int, tries int, reuse_seconds int)
RETURNS TABLE(job uuid,cached boolean) LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE found_id uuid;
BEGIN
 PERFORM krino.require_kind(ARRAY['manager']);
 IF fmt='profiled' THEN
   IF (disk,tries,reuse_seconds) IS DISTINCT FROM (0,3,0) THEN RAISE EXCEPTION 'profile limits'; END IF;
   PERFORM krino.check_budget(body,rev,cores,mem,lifespan);
 END IF;
 IF lifespan NOT BETWEEN 1 AND 86400 OR reuse_seconds NOT BETWEEN 0 AND 86400 THEN RAISE EXCEPTION 'invalid time budget'; END IF;
 -- Serialize intake for this tenant so a burst cannot exceed its queue cap.
 PERFORM pg_advisory_xact_lock(118012,hashtext(krino.scope()));
 IF reuse_seconds>0 THEN
   SELECT id INTO found_id FROM krino.jobs WHERE digest=sha256(body) AND revision=rev AND format=fmt
     AND state='complete' AND finished>clock_timestamp()-make_interval(secs=>reuse_seconds)
     ORDER BY finished DESC LIMIT 1;
   IF found_id IS NOT NULL THEN
     INSERT INTO krino.audit(job,action) VALUES(found_id,'cache_hit');
     RETURN QUERY SELECT found_id,true; RETURN;
   END IF;
 END IF;
 IF (SELECT count(*) FROM krino.jobs WHERE state IN ('queued','running'))>=256 THEN RAISE EXCEPTION 'queue full'; END IF;
 INSERT INTO krino.jobs(input,format,revision,cpu,memory,scratch,deadline,max_attempts)
 VALUES(body,fmt,rev,cores,mem,disk,clock_timestamp()+make_interval(secs=>lifespan),tries) RETURNING id INTO found_id;
 RETURN QUERY SELECT found_id,false;
END $$;
CREATE OR REPLACE FUNCTION krino.submit_profile(body bytea,rev text,cores int,mem int,lifespan int)
RETURNS TABLE(job uuid,cached boolean) LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE active uuid;
BEGIN
 PERFORM krino.require_kind(ARRAY['manager']);
 PERFORM krino.check_budget(body,rev,cores,mem,lifespan);
 PERFORM pg_advisory_xact_lock(118012,hashtext(krino.scope()));
 SELECT id INTO active FROM krino.jobs WHERE digest=sha256(body) AND format='profiled' AND revision=rev AND state IN ('queued','running') LIMIT 1;
 IF FOUND THEN RETURN QUERY SELECT active,false; RETURN; END IF;
 RETURN QUERY SELECT * FROM krino.submit(body,'profiled',rev,cores,mem,0,lifespan,3,0);
END $$;
