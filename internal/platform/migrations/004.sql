-- A stream describes an externally supplied, signed snapshot. Advancing the
-- trusted policy invalidates its current assessment even before data arrives.
CREATE TABLE krino.streams (
 tenant text NOT NULL DEFAULT krino.scope(),
 stream text NOT NULL CHECK(stream ~ '^[a-z][a-z0-9_-]{0,47}$'),
 policy bytea NOT NULL CHECK(octet_length(policy)=32),
 epoch timestamptz NOT NULL,
 expires timestamptz NOT NULL CHECK(expires>epoch),
 cadence int NOT NULL CHECK(cadence BETWEEN 60 AND 2592000),
 latest uuid,
 watermark timestamptz,
 due timestamptz NOT NULL,
 PRIMARY KEY(tenant,stream),
 FOREIGN KEY(tenant,latest) REFERENCES krino.jobs(tenant,id)
);
CREATE TABLE krino.receipts (
 tenant text NOT NULL DEFAULT krino.scope(),
 job uuid NOT NULL,
 stream text NOT NULL,
 policy bytea NOT NULL CHECK(octet_length(policy)=32),
 signature bytea NOT NULL CHECK(octet_length(signature)=64),
 captured timestamptz NOT NULL,
 valid_until timestamptz NOT NULL CHECK(valid_until>captured),
 PRIMARY KEY(tenant,job),
 FOREIGN KEY(tenant,stream) REFERENCES krino.streams(tenant,stream),
 FOREIGN KEY(tenant,job) REFERENCES krino.jobs(tenant,id)
);
ALTER TABLE krino.streams ENABLE ROW LEVEL SECURITY;
ALTER TABLE krino.streams FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_only ON krino.streams USING(tenant=krino.scope()) WITH CHECK(tenant=krino.scope());
ALTER TABLE krino.receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE krino.receipts FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_only ON krino.receipts USING(tenant=krino.scope()) WITH CHECK(tenant=krino.scope());

CREATE FUNCTION krino.track(label text,pin bytea,since_at timestamptz,until_at timestamptz,period int)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE old krino.streams;
BEGIN
 PERFORM krino.require_kind(ARRAY['manager']);
 IF since_at>clock_timestamp() OR until_at<=clock_timestamp() THEN RAISE EXCEPTION 'inactive policy'; END IF;
 PERFORM pg_advisory_xact_lock(118014,hashtext(krino.scope()));
 SELECT * INTO old FROM krino.streams WHERE stream=label FOR UPDATE;
 IF FOUND THEN
   IF old.policy=pin AND old.cadence=period THEN RETURN; END IF;
   IF since_at<=old.epoch THEN RAISE EXCEPTION 'policy rollback or conflict'; END IF;
   UPDATE krino.streams SET policy=pin,epoch=since_at,expires=until_at,cadence=period,latest=NULL,due=clock_timestamp() WHERE stream=label;
 ELSE
   IF (SELECT count(*) FROM krino.streams)>=256 THEN RAISE EXCEPTION 'stream limit'; END IF;
   INSERT INTO krino.streams(stream,policy,epoch,expires,cadence,due) VALUES(label,pin,since_at,until_at,period,clock_timestamp());
 END IF;
 INSERT INTO krino.audit(action) VALUES('policy_activated');
END $$;

CREATE FUNCTION krino.renew(label text,pin bytea,body bytea,sig bytea,taken timestamptz,until_at timestamptz,cores int,mem int,disk int,lifetime int,tries int)
RETURNS TABLE(target uuid,created boolean)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE current_stream krino.streams; ticket uuid; next_due timestamptz; tick timestamptz;
BEGIN
 PERFORM krino.require_kind(ARRAY['manager']);
 SELECT * INTO current_stream FROM krino.streams WHERE stream=label FOR UPDATE;
 IF NOT FOUND OR current_stream.policy IS DISTINCT FROM pin THEN RAISE EXCEPTION 'wrong policy'; END IF;
 tick:=clock_timestamp();
 next_due:=least(current_stream.expires,until_at,taken+make_interval(secs=>current_stream.cadence));
 IF taken>tick OR taken<current_stream.epoch OR next_due<=tick OR until_at>current_stream.expires THEN RAISE EXCEPTION 'stale evidence'; END IF;
 IF current_stream.watermark IS NOT NULL AND taken<=current_stream.watermark THEN
   IF taken=current_stream.watermark AND EXISTS(SELECT FROM krino.jobs j WHERE j.id=current_stream.latest AND j.digest=sha256(body)) THEN
     RETURN QUERY SELECT current_stream.latest,false; RETURN;
   END IF;
   RAISE EXCEPTION 'replayed evidence';
 END IF;
 SELECT job INTO ticket FROM krino.submit(body,'snapshot',encode(sha256('krino.renew/v1'::bytea||pin),'hex'),cores,mem,disk,lifetime,tries,0);
 UPDATE krino.jobs SET deadline=least(deadline,next_due) WHERE id=ticket;
 INSERT INTO krino.receipts(job,stream,policy,signature,captured,valid_until) VALUES(ticket,label,pin,sig,taken,until_at);
 UPDATE krino.streams SET latest=ticket,watermark=taken,due=next_due WHERE stream=label;
 INSERT INTO krino.audit(job,action) VALUES(ticket,'renewal_queued');
 RETURN QUERY SELECT ticket,true;
END $$;

CREATE FUNCTION krino.stream_status() RETURNS SETOF jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 PERFORM krino.require_kind(ARRAY['manager','reader']);
 RETURN QUERY SELECT jsonb_build_object('stream',s.stream,'policy_sha256',encode(s.policy,'hex'),'expires',s.expires,
 'job',s.latest,'due',s.due,'last_capture',s.watermark,'job_state',j.state,
 'status',CASE WHEN s.expires<=clock_timestamp() THEN 'expired_policy'
 WHEN s.latest IS NULL THEN 'awaiting_evidence' WHEN s.due<=clock_timestamp() THEN 'overdue' ELSE j.state END)
 FROM krino.streams s LEFT JOIN krino.jobs j ON j.id=s.latest ORDER BY s.stream;
END $$;

CREATE FUNCTION krino.latest_evidence(label text,pin bytea) RETURNS TABLE(target uuid,sig bytea,deadline timestamptz)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 PERFORM krino.require_kind(ARRAY['manager','reader']);
 RETURN QUERY SELECT s.latest,r.signature,s.due FROM krino.streams s JOIN krino.receipts r ON r.job=s.latest
 WHERE s.stream=label AND s.policy=pin AND r.policy=pin AND s.due>clock_timestamp() AND s.expires>clock_timestamp();
END $$;

-- Existing runtime logins already have schema usage. Extend only the
-- specific function privileges needed after upgrading from schema 3.
DO $$
DECLARE m record;
BEGIN
 FOR m IN SELECT login,kind FROM krino.members JOIN pg_catalog.pg_roles ON rolname=login WHERE kind IN ('manager','reader') LOOP
   EXECUTE format('GRANT EXECUTE ON FUNCTION krino.latest_evidence(text,bytea), krino.stream_status() TO %I',m.login);
   IF m.kind='manager' THEN
     EXECUTE format('GRANT EXECUTE ON FUNCTION krino.track(text,bytea,timestamptz,timestamptz,int), krino.renew(text,bytea,bytea,bytea,timestamptz,timestamptz,int,int,int,int,int) TO %I',m.login);
   END IF;
 END LOOP;
END $$;
