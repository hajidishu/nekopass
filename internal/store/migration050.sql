-- Keep the previously managed address and any in-flight operation in slot 1.
UPDATE node_ip_recovery SET
 v6_status=jsonb_build_object('slots',jsonb_build_object('1',v6_status ||
 jsonb_build_object('current',COALESCE(NULLIF(v6_status->>'current',''),config->>'ipv6_source',''))),
 'last_changed_unix',COALESCE((v6_status->>'last_changed_unix')::bigint,0)),
 v6_observation='{}',
 config=(config-'ipv6_source') || '{"ipv6_ordinals":[1]}'::jsonb;
UPDATE node_ddns SET config=config || '{"ordinal":1}'::jsonb
 WHERE config->>'ipv6'='true' AND config->>'ip_source'='recovery';
INSERT INTO schema_version VALUES(50);
