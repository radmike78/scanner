-- Retain the original ledger and its forced tenant row policy. Project only
-- public revision metadata. Never grant table access or expose member names.
CREATE FUNCTION krino.research_revisions()
RETURNS TABLE(pin text, signer_hash text, fetched timestamptz, deadline timestamptz,
              recorded timestamptz, kev jsonb, epss jsonb)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 PERFORM krino.require_kind(ARRAY['manager','reader']);
 RETURN QUERY
 SELECT h.digest,h.signer,h.retrieved,h.expires,h.accepted,h.signals->'kev',h.signals->'epss'
 FROM krino.research_history AS h
 WHERE h.tenant=krino.scope()
 ORDER BY h.retrieved DESC LIMIT 12;
END $$;

REVOKE ALL ON FUNCTION krino.research_revisions() FROM PUBLIC;
DO $$
DECLARE m record;
BEGIN
 FOR m IN SELECT login FROM krino.members JOIN pg_catalog.pg_roles ON rolname=login WHERE kind IN ('manager','reader') LOOP
  EXECUTE format('GRANT EXECUTE ON FUNCTION krino.research_revisions() TO %I',m.login);
 END LOOP;
END $$;
