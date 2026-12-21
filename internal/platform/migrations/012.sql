-- Automation may only nominate one pinned image or one explicitly named
-- tag transition. The ordinary queue and worker still enforce each grant.
CREATE TABLE krino.scan_rules(
 tenant text NOT NULL DEFAULT krino.scope(), id uuid NOT NULL DEFAULT gen_random_uuid(),
 actor name NOT NULL DEFAULT session_user, owner_key text NOT NULL CHECK(owner_key ~ '^[a-f0-9]{64}$'),
 plan jsonb NOT NULL CHECK(octet_length(plan::text)<=8192),
 created timestamptz NOT NULL DEFAULT clock_timestamp(), due timestamptz NOT NULL, deadline timestamptz NOT NULL,
 remaining int NOT NULL CHECK(remaining BETWEEN 0 AND 8),
 state text NOT NULL DEFAULT 'scheduled' CHECK(state IN ('scheduled','finished','blocked','stopped','expired')),
 last_scan uuid, PRIMARY KEY(tenant,id)
);
CREATE UNIQUE INDEX scan_rule_image ON krino.scan_rules(tenant,(plan#>>'{request,selection,image,digest}'))
 WHERE state='scheduled';
ALTER TABLE krino.scan_rules ENABLE ROW LEVEL SECURITY;
ALTER TABLE krino.scan_rules FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_only ON krino.scan_rules USING(tenant=krino.scope()) WITH CHECK(tenant=krino.scope());

CREATE FUNCTION krino.add_scan_rule(owner_id text, p jsonb, until_at timestamptz)
RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE new_id uuid; delay int:=(p->>'seconds')::int; total int:=(p->>'count')::int;
BEGIN
 PERFORM krino.require_kind(ARRAY['manager']);
 PERFORM pg_advisory_xact_lock(118012,hashtext(krino.scope()));
 PERFORM pg_advisory_xact_lock(118020,hashtext(krino.scope()));
 DELETE FROM krino.scan_rules WHERE deadline<clock_timestamp()-interval '1 day';
 UPDATE krino.scan_rules SET state='expired' WHERE state='scheduled' AND deadline<=clock_timestamp();
 IF (delay IN (0,300,900,3600) AND total BETWEEN 1 AND 8
    AND ((delay=0 AND total=1 AND jsonb_array_length(p#>'{request,links}')=1 AND p ? 'successor')
     OR (delay>0 AND NOT (p ? 'successor') AND jsonb_array_length(p#>'{request,links}')<=1))
    AND clock_timestamp()+make_interval(secs=>delay*total)<until_at AND until_at<=clock_timestamp()+interval '24 hours'
    AND (SELECT count(*) FROM krino.scan_rules WHERE state='scheduled')<8
    AND (SELECT count(*) FROM krino.scan_rules)<128
    AND krino.scan_scope(p->'request')) IS NOT TRUE THEN RAISE EXCEPTION 'invalid rule'; END IF;
 INSERT INTO krino.scan_rules(owner_key,plan,due,deadline,remaining)
 VALUES(owner_id,p,clock_timestamp()+make_interval(secs=>delay),until_at,total) RETURNING id INTO new_id;
 INSERT INTO krino.audit(action) VALUES('rule_created:'||new_id);
 RETURN new_id;
END $$;

CREATE FUNCTION krino.list_scan_rules(owner_id text, stop_id uuid)
RETURNS SETOF jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 PERFORM krino.require_kind(ARRAY['manager']);
 IF stop_id IS NOT NULL THEN
  UPDATE krino.scan_rules SET state='stopped' WHERE id=stop_id AND owner_key=owner_id AND actor=session_user
    AND state='scheduled' AND deadline>clock_timestamp();
  IF NOT FOUND THEN RAISE EXCEPTION 'no active rule'; END IF;
  INSERT INTO krino.audit(action) VALUES('rule_stopped:'||stop_id);
 END IF;
 RETURN QUERY SELECT jsonb_build_object('id',id,'plan',plan,'due',due,'remaining',remaining,'deadline',deadline,
  'state',CASE WHEN state='scheduled' AND deadline<=clock_timestamp() THEN 'expired' ELSE state END,
  'last_scan',last_scan)
 FROM krino.scan_rules WHERE owner_key=owner_id AND actor=session_user
 ORDER BY (state='scheduled' AND deadline>clock_timestamp()) DESC,created DESC LIMIT 24;
END $$;

CREATE FUNCTION krino.tick_scan_rule(owner_id text, target uuid, observed timestamptz, ready boolean)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE q krino.scan_rules; item jsonb; ref jsonb; hits jsonb; replacement jsonb;
 delay int; scan_id uuid; result text:='blocked';
BEGIN
 PERFORM krino.require_kind(ARRAY['manager']);
 PERFORM pg_advisory_xact_lock(118012,hashtext(krino.scope()));
 PERFORM pg_advisory_xact_lock(118020,hashtext(krino.scope()));
 SELECT * INTO q FROM krino.scan_rules WHERE id=target AND actor=session_user AND owner_key=owner_id
   AND state='scheduled' AND due=observed AND due<=clock_timestamp() AND deadline>clock_timestamp() FOR UPDATE;
 IF NOT FOUND THEN RETURN; END IF;
 item:=q.plan->'request';
 ref:=item#>'{links,0}';
 delay:=(q.plan->>'seconds')::int;
 replacement:=q.plan->'successor';
 IF ready AND ref IS NOT NULL THEN
  -- Resolve a single fresh capture while holding the same catalog lock
  -- used for queue admission. No searching older or disconnected captures.
  SELECT jsonb_agg(jsonb_build_object('image',i,'capture',c.seq::text)) INTO hits
   FROM (SELECT * FROM krino.catalogs WHERE id=ref->>'registry' ORDER BY seq DESC LIMIT 1) c,
   jsonb_array_elements(c.body->'repositories') r,jsonb_array_elements(r->'images') i
   WHERE c.recorded<=clock_timestamp() AND c.due>clock_timestamp()
    AND c.body->>'state'='connected' AND c.body->>'host'=ref->>'authority'
    AND r->>'state'='connected' AND r->>'name'=ref->>'repository'
    AND i->>'platform'=ref#>>'{image,platform}' AND i->>'tag'=ref#>>'{image,tag}';
  ready:=jsonb_array_length(hits)=1;
  IF ready THEN
   IF hits#>'{0,image}'=ref->'image' THEN
    IF delay=0 THEN
     UPDATE krino.scan_rules SET due=clock_timestamp()+interval '15 seconds' WHERE id=target;
     RETURN;
    END IF;
   ELSIF delay=0 AND hits#>>'{0,image,digest}'=replacement->>'digest'
    AND (replacement#>>'{origin,index}' IS NULL OR replacement#>>'{origin,index}'=hits#>>'{0,image,index}') THEN
    item:=jsonb_set(item,'{selection,image}',replacement);
   ELSE ready:=false;
   END IF;
   item:=jsonb_set(item,'{links,0}',ref||(hits->0));
  END IF;
 END IF;
 IF ready THEN
  BEGIN
   SELECT * INTO STRICT scan_id FROM krino.enqueue_scans(owner_id,jsonb_build_array(item),0,q.deadline);
   q.remaining:=q.remaining-1;
   result:=CASE WHEN q.remaining=0 THEN 'finished' ELSE 'scheduled' END;
  EXCEPTION WHEN unique_violation OR raise_exception THEN result:='blocked';
  END;
 END IF;
 UPDATE krino.scan_rules SET remaining=q.remaining,state=result,last_scan=coalesce(scan_id,q.last_scan),
    due=clock_timestamp()+make_interval(secs=>delay) WHERE id=target;
 INSERT INTO krino.audit(action) VALUES('rule_'||result||':'||target||coalesce(':'||scan_id,''));
END $$;

REVOKE ALL ON FUNCTION krino.add_scan_rule(text,jsonb,timestamptz),krino.list_scan_rules(text,uuid),
 krino.tick_scan_rule(text,uuid,timestamptz,boolean) FROM PUBLIC;
DO $$
DECLARE m record;
BEGIN
 FOR m IN SELECT login FROM krino.members JOIN pg_catalog.pg_roles ON rolname=login WHERE kind='manager' LOOP
  EXECUTE format('GRANT EXECUTE ON FUNCTION krino.add_scan_rule(text,jsonb,timestamptz),krino.list_scan_rules(text,uuid),krino.tick_scan_rule(text,uuid,timestamptz,boolean) TO %I',m.login);
 END LOOP;
END $$;
