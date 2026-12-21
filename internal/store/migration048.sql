-- Keep the old task ID for A and allocate a separate task for AAAA.
CREATE TEMP TABLE ddns_split ON COMMIT DROP AS
 SELECT node_id,task_id,nextval('node_ddns_task_seq') AS new_task
 FROM node_ddns WHERE config->>'ipv4'='true' AND config->>'ipv6'='true';

INSERT INTO node_ddns(node_id,task_id,config,generation,status,status_received_at)
 SELECT d.node_id,s.new_task,d.config || '{"ipv4":false}'::jsonb,d.generation+1,
 (d.status - 'ipv4' - 'observed_ipv4' - 'error') ||
 jsonb_build_object('generation',d.generation+1,'state',CASE WHEN d.config->>'enabled'='true' THEN 'pending' ELSE 'disabled' END),d.status_received_at
 FROM node_ddns d JOIN ddns_split s USING(node_id,task_id);
INSERT INTO node_ip_state(node_id,task_id,generation,checked_unix,ipv6,ddns_state)
 SELECT p.node_id,s.new_task,p.generation,p.checked_unix,p.ipv6,p.ddns_state
 FROM node_ip_state p JOIN ddns_split s USING(node_id,task_id);
UPDATE node_ip_state p SET ipv6='' FROM ddns_split s WHERE (p.node_id,p.task_id)=(s.node_id,s.task_id);
UPDATE node_ddns d SET config=d.config || '{"ipv6":false,"ignore_temporary":false}'::jsonb,
 generation=d.generation+1,status=(d.status - 'ipv6' - 'observed_ipv6' - 'error') ||
 jsonb_build_object('generation',d.generation+1,'state',CASE WHEN d.config->>'enabled'='true' THEN 'pending' ELSE 'disabled' END)
 FROM ddns_split s WHERE (d.node_id,d.task_id)=(s.node_id,s.task_id);
DELETE FROM node_ddns_observations o USING ddns_split s WHERE (o.node_id,o.task_id)=(s.node_id,s.task_id);

-- A single-host network preserves an existing fixed interface selection.
UPDATE node_ddns SET config=config || jsonb_build_object('selection','cidr','ordinal',1,
 'ignore_private_ips',false,'match',(config->>'match') || CASE WHEN config->>'ipv6'='true' THEN '/128' ELSE '/32' END)
 WHERE config->>'ip_source'='interface' AND config->>'selection'='ip';
UPDATE node_ddns SET config=config || '{"ipv4":true}'::jsonb
 WHERE config->>'ipv4'='false' AND config->>'ipv6'='false' AND config->>'enabled'='false';
INSERT INTO schema_version VALUES(48);
