-- All API calls resolve tenant from the login, never a request or SET variable.
CREATE FUNCTION krino.submit(body bytea, fmt text, rev text, cores int, mem int, disk int, lifespan int, tries int, reuse_seconds int)
RETURNS TABLE(job uuid,cached boolean) LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE found_id uuid;
BEGIN
 PERFORM krino.require_kind(ARRAY['manager']);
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

CREATE FUNCTION krino.cancel_job(target uuid) RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 PERFORM krino.require_kind(ARRAY['manager']);
 UPDATE krino.jobs SET state='cancelled',finished=clock_timestamp(),worker=NULL,lease=NULL,expires=NULL
 WHERE id=target AND state IN ('queued','running');
 RETURN FOUND;
END $$;

CREATE FUNCTION krino.register(instance_id uuid,cores int,mem int,disk int) RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 PERFORM krino.require_kind(ARRAY['worker']);
 INSERT INTO krino.workers(login,instance,cpu,memory,scratch,heartbeat)
 VALUES(session_user,instance_id,cores,mem,disk,clock_timestamp())
 ON CONFLICT (tenant,login) DO UPDATE SET instance=excluded.instance,cpu=cores,memory=mem,scratch=disk,heartbeat=clock_timestamp(),draining=false
 WHERE krino.workers.draining OR krino.workers.heartbeat<clock_timestamp()-interval '30 seconds';
 IF NOT FOUND THEN RETURN false; END IF;
 INSERT INTO krino.audit(action) VALUES('registered');
 RETURN true;
END $$;

CREATE FUNCTION krino.drain(instance_id uuid) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 PERFORM krino.require_kind(ARRAY['worker']);
 UPDATE krino.workers SET draining=true WHERE login=session_user AND instance=instance_id AND NOT draining;
 IF FOUND THEN
   UPDATE krino.jobs SET expires=clock_timestamp() WHERE worker=session_user AND state='running';
   INSERT INTO krino.audit(action) VALUES('draining');
 END IF;
END $$;

CREATE FUNCTION krino.reap() RETURNS int LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE n int; tick timestamptz:=clock_timestamp();
BEGIN
 PERFORM krino.require_kind(ARRAY['manager','worker']);
 WITH stale AS (
 SELECT id FROM krino.jobs WHERE state IN ('queued','running') AND
 (deadline<=tick OR expires<=tick) ORDER BY id FOR UPDATE SKIP LOCKED
 )
 UPDATE krino.jobs j SET state=CASE WHEN deadline<=tick THEN 'timed_out'
   WHEN attempts>=max_attempts THEN 'failed' ELSE 'queued' END,
 finished=CASE WHEN deadline<=tick OR attempts>=max_attempts THEN tick END,
 available=tick+make_interval(secs=>least(60,1<<attempts)),worker=NULL,lease=NULL,expires=NULL
 FROM stale WHERE stale.id=j.id;
 GET DIAGNOSTICS n=ROW_COUNT;
 RETURN n;
END $$;

CREATE FUNCTION krino.claim(instance_id uuid) RETURNS TABLE(job uuid,token uuid,fmt text,body bytea,hash bytea,remaining_ms bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE w krino.workers;
BEGIN
 PERFORM krino.require_kind(ARRAY['worker']);
 UPDATE krino.workers SET heartbeat=clock_timestamp() WHERE login=session_user AND instance=instance_id AND NOT draining
 RETURNING * INTO w;
 IF NOT FOUND THEN RAISE EXCEPTION 'worker not active'; END IF;
 PERFORM krino.reap();
 IF EXISTS(SELECT FROM krino.jobs WHERE worker=session_user AND state='running') THEN RETURN; END IF;
 RETURN QUERY WITH candidate AS (
 SELECT id FROM krino.jobs WHERE state='queued' AND available<=clock_timestamp() AND deadline>clock_timestamp()
 AND cpu<=w.cpu AND memory<=w.memory AND scratch<=w.scratch ORDER BY created,id LIMIT 1 FOR UPDATE SKIP LOCKED
 )
 UPDATE krino.jobs j SET state='running',worker=session_user,lease=gen_random_uuid(),
 expires=least(deadline,clock_timestamp()+interval '30 seconds'),attempts=attempts+1
 FROM candidate WHERE j.id=candidate.id RETURNING j.id,j.lease,j.format,j.input,j.digest,
 floor(extract(epoch FROM j.expires-clock_timestamp())*1000)::bigint;
END $$;

CREATE FUNCTION krino.finish(target uuid,token uuid,body bytea,at_time timestamptz,missing int,total int,assets jsonb)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE j krino.jobs;
BEGIN
 PERFORM krino.require_kind(ARRAY['worker']);
 SELECT * INTO j FROM krino.jobs WHERE id=target AND state='running' AND worker=session_user AND lease=token FOR UPDATE;
 IF NOT FOUND OR j.expires<=clock_timestamp() OR j.deadline<=clock_timestamp() THEN RETURN false; END IF;
 IF body IS NULL THEN
   UPDATE krino.jobs SET state='failed',finished=clock_timestamp(),lease=NULL,expires=NULL,worker=NULL WHERE id=target;
   RETURN true;
 END IF;
 IF (j.format='snapshot' AND body<>j.input) OR jsonb_array_length(assets) NOT BETWEEN 1 AND 1000 OR assets IS NULL THEN
   RAISE EXCEPTION 'invalid result';
 END IF;
 INSERT INTO krino.assessments(job,snapshot,captured,gaps,findings) VALUES(target,body,at_time,missing,total);
 INSERT INTO krino.inventory(job,asset,application,kind)
 SELECT target,a.id,a.application,a.kind FROM jsonb_to_recordset(assets) AS a(id text,application text,kind text);
 UPDATE krino.jobs SET state=CASE WHEN missing>0 THEN 'partial' ELSE 'complete' END,
 finished=clock_timestamp(),lease=NULL,expires=NULL,worker=NULL WHERE id=target;
 RETURN true;
END $$;

CREATE FUNCTION krino.evidence(target uuid) RETURNS TABLE(fmt text,source bytea,result bytea,digest bytea,gaps int,findings int)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 PERFORM krino.require_kind(ARRAY['manager','reader']);
 RETURN QUERY SELECT j.format,j.input,a.snapshot,a.digest,a.gaps,a.findings FROM krino.jobs j JOIN krino.assessments a ON j.id=a.job WHERE j.id=target;
END $$;
CREATE FUNCTION krino.history() RETURNS SETOF jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 PERFORM krino.require_kind(ARRAY['manager','reader']);
 RETURN QUERY SELECT jsonb_build_object('id',j.id,'created',j.created,'state',j.state,'attempts',j.attempts,
 'deadline',j.deadline,'finished',j.finished,'revision',j.revision,'gaps',a.gaps,'instances',a.findings,'captured',a.captured)
 FROM krino.jobs j LEFT JOIN krino.assessments a ON j.id=a.job ORDER BY j.created DESC,j.id LIMIT 256;
END $$;
CREATE FUNCTION krino.assets(target uuid) RETURNS SETOF jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 PERFORM krino.require_kind(ARRAY['manager','reader']);
 RETURN QUERY SELECT jsonb_build_object('asset',asset,'application',application,'kind',kind) FROM krino.inventory WHERE job=target ORDER BY asset;
END $$;
CREATE FUNCTION krino.events(after_seq bigint) RETURNS SETOF jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 PERFORM krino.require_kind(ARRAY['manager']);
 RETURN QUERY SELECT to_jsonb(a)-'tenant' FROM krino.audit a WHERE seq>after_seq ORDER BY seq LIMIT 256;
END $$;
CREATE FUNCTION krino.fleet() RETURNS SETOF jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 PERFORM krino.require_kind(ARRAY['manager']);
 RETURN QUERY SELECT jsonb_build_object('login',login,'cpu',cpu,'memory',memory,'scratch',scratch,
 'heartbeat',heartbeat,'state',CASE WHEN draining THEN 'draining' WHEN heartbeat<clock_timestamp()-interval '30 seconds' THEN 'offline' ELSE 'online' END)
 FROM krino.workers ORDER BY login;
END $$;
CREATE FUNCTION krino.ready() RETURNS TABLE(tenant text,kind text,version int)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT m.tenant,m.kind,(SELECT max(v) FROM krino.migrations) FROM krino.members m WHERE m.login=session_user
$$;
