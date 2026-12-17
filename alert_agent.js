#!/usr/bin/env node
'use strict';
// ═══════════════════════════════════════════════════════════════════════════════════════════════
//  OraDeck ALERT AGENT  -  one file, like the Oracle Enterprise Manager agent
//
//  It watches your Oracle databases 24x7 (read-only checks, e-mail / webhook alerts) and keeps running with the
//  browser closed and even when the dashboard (server.js) is stopped.  The dashboard's "Alert Agent" panel only talks to it.
//
//  TWO WAYS TO RUN IT (same file, same code):
//    1) SAME SERVER as the dashboard  - nothing to install; either
//         a) set ALERT_AGENT_URL=http://127.0.0.1:8090 in the dashboard .env and start this file as its own process (recommended), or
//         b) do nothing: server.js loads this file and runs the agent inside the dashboard process (old behaviour).
//    2) SEPARATE SERVER (a small VM near the databases)  - copy this file there and run:   node alert_agent.js
//         AGENT_HOST=0.0.0.0  AGENT_PORT=8090  AGENT_TOKEN=<secret>        (in the agent's .env)
//         and in the dashboard's .env:  ALERT_AGENT_URL=http://<agent-server>:8090   AGENT_TOKEN=<the same secret>
//
//  CREDENTIALS - all encrypted at rest with the SAME scheme as the dashboard (AES-256-GCM, "enc:v1:..."):
//    * database passwords      -> .alert_agent_databases.json   (add with:  node alert_agent.js --add-db)
//    * secrets in .env         -> SMTP_PASS, AGENT_TOKEN, ORACLE_PASSWORD ... (encrypt with:  node alert_agent.js --encrypt-env)
//    * host (SSH) passwords and the webhook URL entered in the panel -> alert_agent/config.json (encrypted by the agent itself)
//    KEY: set ORADECK_SECRET_KEY (32+ random characters) as an environment/service variable (best), or let the agent create
//    .oracle_db_registry.key next to this file (owner-only).  LOSE THE KEY = the saved passwords cannot be read: back it up.
//    If this file sits next to the dashboard's server.js it uses the same key file and also sees the dashboard's database list.
//
//  COMMANDS:   node alert_agent.js                 start the agent
//              node alert_agent.js --add-db        add a database (password is asked hidden, stored encrypted)
//              node alert_agent.js --import-dbs [file]  add/update many databases from a file (default databases.json); passwords are
//                                          encrypted and then REMOVED from that file
//              node alert_agent.js --list-dbs      list databases (passwords are never shown)
//              node alert_agent.js --test-db <id>  connect to one database and run SELECT 1
//              node alert_agent.js --remove-db <id>
//              node alert_agent.js --encrypt-env [path/to/.env]
//              node alert_agent.js --gen-key       print a new random ORADECK_SECRET_KEY
//              node alert_agent.js --help
//  Needs:  npm install express oracledb nodemailer ssh2        (nodemailer = e-mail, ssh2 = optional host checks)
// ═══════════════════════════════════════════════════════════════════════════════════════════════
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

// who am I: host name, addresses and a (hashed) machine id - the dashboard compares them with its own to tell "same server" from "different server"
let _EMBEDDED = false;          // true when the agent runs inside the dashboard process (same server)
function _hostInfo() {
  const os = require('os'), cr = require('crypto'); let mid = '';
  try { mid = require('fs').readFileSync('/etc/machine-id', 'utf8').trim(); } catch (e) {}
  const ips = []; try { Object.values(os.networkInterfaces()).forEach(l => (l || []).forEach(a => { if (a && !a.internal && a.family === 'IPv4') ips.push(a.address); })); } catch (e) {}
  return { embedded: _EMBEDDED, name: os.hostname(), ips: ips.slice(0, 6), machineId: mid ? cr.createHash('sha256').update('oradeck:' + mid).digest('hex').slice(0, 16) : '' };
}

// ── 1. THE MONITORING CORE (checks, alert lifecycle, e-mail digests, webhook, /api/alerts/* routes) ─────────────────
const _alertAgentCore = (function () {
'use strict';
const module = { exports: {} };
// ════════════════════════════════════════════════════════════════════════════════════════════
//  OraDeck Alert Agent — 24x7 server-side monitoring (works with the browser closed)
//
//  Every `intervalSec` seconds, for each selected database it runs a fixed set of READ-ONLY queries,
//  turns the results into findings (WARNING / CRITICAL), and keeps an alert lifecycle:
//     pending (must be seen twice in a row) → OPEN → ACK (acknowledged by a person) → CLEARED
//  Notifications are sent by e-mail (digest per cycle) and retried until they are delivered.
//  Everything (config, alerts, undelivered mails) is saved in ./alert_agent/*.json and survives restarts.
//
//  Honest limits: it only sees what the Oracle user can see; if server.js itself is down nothing is sent.
// ════════════════════════════════════════════════════════════════════════════════════════════
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

// ── fixed, read-only SQL (never built from user input) ──────────────────────────────────────
const SQL = {
  tpsctr:  `SELECT SUM(VALUE) AS V FROM GV$SYSSTAT WHERE NAME IN ('user commits','user rollbacks')`,
  inst:    `SELECT i.INSTANCE_NAME, i.STATUS, i.DATABASE_STATUS, d.DATABASE_ROLE, d.OPEN_MODE, d.LOG_MODE, ROUND((SYSDATE-i.STARTUP_TIME)*1440,1) AS UP_MIN FROM V$INSTANCE i, V$DATABASE d`,
  ts:      `SELECT m.TABLESPACE_NAME AS OBJ, ROUND(m.USED_PERCENT,1) AS USED_PCT, ROUND((m.TABLESPACE_SIZE-m.USED_SPACE)*t.BLOCK_SIZE/1073741824,2) AS FREE_GB FROM DBA_TABLESPACE_USAGE_METRICS m JOIN DBA_TABLESPACES t ON t.TABLESPACE_NAME=m.TABLESPACE_NAME WHERE t.CONTENTS='PERMANENT'`,
  temp:    `SELECT TABLESPACE_NAME AS OBJ, ROUND((TABLESPACE_SIZE-FREE_SPACE)*100/NULLIF(TABLESPACE_SIZE,0),1) AS USED_PCT FROM DBA_TEMP_FREE_SPACE`,
  dgstats: `SELECT NAME, VALUE FROM V$DATAGUARD_STATS WHERE NAME IN ('apply lag','transport lag')`,
  dgdest:  `SELECT DEST_ID, STATUS, ERROR FROM V$ARCHIVE_DEST_STATUS WHERE STATUS='ERROR'`,
  dggap:   `SELECT COUNT(*) AS CNT FROM V$ARCHIVE_GAP`,
  alertlog:`SELECT REGEXP_SUBSTR(MESSAGE_TEXT,'ORA-[0-9]{5}') AS CODE, COUNT(*) AS CNT, TO_CHAR(MAX(ORIGINATING_TIMESTAMP),'YYYY-MM-DD HH24:MI:SS') AS LAST_AT FROM V$DIAG_ALERT_EXT WHERE ORIGINATING_TIMESTAMP > SYSTIMESTAMP - INTERVAL '60' MINUTE AND REGEXP_LIKE(MESSAGE_TEXT,'ORA-(00600|07445|04030|04031|01578|00603|00494|01157|00257)') GROUP BY REGEXP_SUBSTR(MESSAGE_TEXT,'ORA-[0-9]{5}')`,
  redo:    `SELECT COUNT(*) AS CNT FROM V$LOG_HISTORY WHERE FIRST_TIME>SYSDATE-1/24`,
  undo:    `SELECT NVL(SUM(NOSPACEERRCNT),0) AS NOSPACE, NVL(SUM(SSOLDERRCNT),0) AS SNAPOLD FROM V$UNDOSTAT WHERE END_TIME>SYSDATE-1/24`,
  sched:   `SELECT OWNER||'.'||JOB_NAME AS OBJ, COUNT(*) AS CNT FROM DBA_SCHEDULER_JOB_RUN_DETAILS WHERE STATUS='FAILED' AND LOG_DATE>SYSTIMESTAMP-INTERVAL '60' MINUTE GROUP BY OWNER, JOB_NAME ORDER BY 2 DESC FETCH FIRST 100 ROWS ONLY`,
  invalid: `SELECT OWNER AS OBJ, COUNT(*) AS CNT FROM DBA_OBJECTS WHERE STATUS='INVALID' AND ORACLE_MAINTAINED='N' GROUP BY OWNER`,
  unusable:`SELECT OWNER AS OBJ, COUNT(*) AS CNT FROM DBA_INDEXES WHERE STATUS='UNUSABLE' AND OWNER IN (SELECT USERNAME FROM DBA_USERS WHERE ORACLE_MAINTAINED='N') GROUP BY OWNER`,
  sysm:    `SELECT METRIC_NAME AS N, VALUE AS V FROM V$SYSMETRIC WHERE GROUP_ID=2 AND METRIC_NAME IN ('Host CPU Utilization (%)','Average Synchronous Single-Block Read Latency','Average Active Sessions','Buffer Cache Hit Ratio','Library Cache Hit Ratio','Hard Parse Count Per Sec','User Transaction Per Sec','Parse Failure Count Per Sec','Shared Pool Free %','CPU Usage Per Sec') UNION ALL SELECT 'cpu_count', TO_NUMBER(VALUE) FROM V$PARAMETER WHERE NAME='cpu_count' UNION ALL SELECT 'num_cpus', VALUE FROM V$OSSTAT WHERE STAT_NAME='NUM_CPUS'`,
  locked:  `SELECT USERNAME AS OBJ, TO_CHAR(LOCK_DATE,'YYYY-MM-DD HH24:MI') AS LOCKED_AT FROM DBA_USERS WHERE ACCOUNT_STATUS='LOCKED(TIMED)' AND ORACLE_MAINTAINED='N'`,
  expiry:  `SELECT USERNAME AS OBJ, ROUND(EXPIRY_DATE-SYSDATE,1) AS DAYS_LEFT, ACCOUNT_STATUS AS ST FROM DBA_USERS WHERE ORACLE_MAINTAINED='N' AND ACCOUNT_STATUS IN ('OPEN','EXPIRED(GRACE)','EXPIRED') AND EXPIRY_DATE IS NOT NULL AND EXPIRY_DATE < SYSDATE+60 ORDER BY 2 FETCH FIRST 100 ROWS ONLY`,
  fra:     `SELECT NAME AS OBJ, ROUND(SPACE_USED*100/NULLIF(SPACE_LIMIT,0),1) AS USED_PCT FROM V$RECOVERY_FILE_DEST`,
  asm:     `SELECT NAME AS OBJ, ROUND((TOTAL_MB-FREE_MB)*100/NULLIF(TOTAL_MB,0),1) AS USED_PCT FROM V$ASM_DISKGROUP WHERE TOTAL_MB>0`,
  res:     `SELECT RESOURCE_NAME, CURRENT_UTILIZATION AS CUR, LIMIT_VALUE FROM V$RESOURCE_LIMIT WHERE RESOURCE_NAME IN ('processes','sessions','transactions','enqueue_locks','enqueue_resources','dml_locks','parallel_max_servers','max_shared_servers')`,
  blocked: `SELECT COUNT(*) AS CNT, NVL(MAX(SECONDS_IN_WAIT),0) AS MAXWAIT FROM GV$SESSION WHERE BLOCKING_SESSION IS NOT NULL AND SECONDS_IN_WAIT>=60 AND STATE='WAITING'`,
  backup:  `SELECT ROUND((SYSDATE-MAX(END_TIME))*24,1) AS HRS, COUNT(*) AS CNT FROM V$RMAN_BACKUP_JOB_DETAILS WHERE STATUS IN ('COMPLETED','COMPLETED WITH WARNINGS') AND INPUT_TYPE IN ('DB FULL','DB INCR')`,
  bkfail:  `SELECT COUNT(*) AS CNT FROM V$RMAN_BACKUP_JOB_DETAILS WHERE STATUS='FAILED' AND START_TIME>SYSDATE-1`,
  archlog: `SELECT TO_CHAR(THREAD#) AS OBJ, ROUND(100*SUM(CASE WHEN ARCHIVED='NO' AND STATUS<>'CURRENT' THEN 1 ELSE 0 END)/NULLIF(COUNT(*)-1,0)) AS USED_PCT FROM V$LOG GROUP BY THREAD#`,
  ltxn:    `SELECT COUNT(*) AS CNT, NVL(ROUND(MAX((SYSDATE-START_DATE)*1440)),0) AS MAXMIN FROM V$TRANSACTION`,
  dlk:     `SELECT VALUE AS V FROM V$SYSSTAT WHERE NAME='enqueue deadlocks'`,
  corrupt: `SELECT COUNT(*) AS CNT FROM V$DATABASE_BLOCK_CORRUPTION`,
  dfile:   `SELECT NAME AS OBJ, STATUS AS ST FROM V$DATAFILE WHERE STATUS IN ('OFFLINE','RECOVER','SYSOFF')`,
  rmember: `SELECT MEMBER AS OBJ, TO_CHAR(GROUP#) AS GRP, STATUS AS ST FROM V$LOGFILE WHERE STATUS='INVALID'`,
  logsync: `SELECT MAX(ROUND(10*TIME_WAITED/NULLIF(WAIT_COUNT,0),1)) AS MS FROM V$EVENTMETRIC WHERE WAIT_COUNT>=10 AND EVENT_ID=(SELECT EVENT_ID FROM V$EVENT_NAME WHERE NAME='log file sync')`,
  wclass:  `SELECT n.WAIT_CLASS AS OBJ, ROUND(MAX(m.AVERAGE_WAITER_COUNT),2) AS AAS FROM V$WAITCLASSMETRIC m JOIN V$SYSTEM_WAIT_CLASS n ON n.WAIT_CLASS#=m.WAIT_CLASS# WHERE n.WAIT_CLASS<>'Idle' GROUP BY n.WAIT_CLASS`,
  cursors: `SELECT NVL(MAX(s.VALUE),0) AS CUR, MAX(TO_NUMBER(p.VALUE)) AS LIM FROM V$SESSTAT s JOIN V$STATNAME n ON n.STATISTIC#=s.STATISTIC# CROSS JOIN (SELECT VALUE FROM V$PARAMETER WHERE NAME='open_cursors') p WHERE n.NAME='opened cursors current'`,
  suspended:`SELECT TO_CHAR(SESSION_ID) AS OBJ, ERROR_MSG AS MSG FROM DBA_RESUMABLE WHERE STATUS='SUSPENDED'`,
  dgerr:   `SELECT COUNT(*) AS CNT, MAX(MESSAGE) AS MSG FROM V$DATAGUARD_STATUS WHERE SEVERITY IN ('Error','Fatal') AND TIMESTAMP>SYSDATE-1/24`,
  dgapply: `SELECT COUNT(*) AS CNT FROM V$MANAGED_STANDBY WHERE PROCESS LIKE 'MRP%'`,
  bjobs:   `SELECT 'DBMS_JOB '||TO_CHAR(JOB) AS OBJ FROM DBA_JOBS WHERE BROKEN='Y' UNION ALL SELECT 'SCHEDULER '||OWNER||'.'||JOB_NAME FROM DBA_SCHEDULER_JOBS WHERE STATE='BROKEN' FETCH FIRST 100 ROWS ONLY`,
  dfail:   `SELECT COUNT(*) AS CNT, SUM(CASE WHEN PRIORITY='CRITICAL' THEN 1 ELSE 0 END) AS CRIT FROM V$IR_FAILURE WHERE STATUS='OPEN'`,
  incid:   `SELECT COUNT(*) AS CNT FROM V$DIAG_INCIDENT WHERE CREATE_TIME>SYSTIMESTAMP-INTERVAL '60' MINUTE`,
  asmdisk: `SELECT NAME AS OBJ, MODE_STATUS||'/'||STATE AS ST FROM V$ASM_DISK WHERE GROUP_NUMBER>0 AND (MODE_STATUS<>'ONLINE' OR STATE NOT IN ('NORMAL'))`,
  pdb:     `SELECT NAME AS OBJ, OPEN_MODE AS ST FROM V$PDBS WHERE NAME<>'PDB$SEED'`,
  flogin:  `SELECT COUNT(*) AS CNT FROM UNIFIED_AUDIT_TRAIL WHERE ACTION_NAME='LOGON' AND RETURN_CODE<>0 AND EVENT_TIMESTAMP>SYSTIMESTAMP-INTERVAL '60' MINUTE`,
  osswap:  `SELECT 'swap' AS OBJ, CASE WHEN SWAP_TOTAL = 0 THEN 0 ELSE ROUND(100*(1-SWAP_FREE/SWAP_TOTAL),1) END AS USED_PCT FROM (SELECT MAX(CASE STAT_NAME WHEN 'SWAP_FREE_BYTES' THEN VALUE END) AS SWAP_FREE, MAX(CASE STAT_NAME WHEN 'SWAP_TOTAL_BYTES' THEN VALUE END) AS SWAP_TOTAL FROM V$OSSTAT)`,
  pga:     `SELECT 'PGA' AS OBJ, ROUND(100*(SELECT VALUE FROM V$PGASTAT WHERE NAME='total PGA allocated')/NULLIF((SELECT TO_NUMBER(VALUE) FROM V$PARAMETER WHERE NAME='pga_aggregate_limit'),0),1) AS USED_PCT FROM DUAL`,
  undots:  `SELECT m.TABLESPACE_NAME AS OBJ, ROUND(m.USED_PERCENT,1) AS USED_PCT FROM DBA_TABLESPACE_USAGE_METRICS m JOIN DBA_TABLESPACES t ON t.TABLESPACE_NAME=m.TABLESPACE_NAME WHERE t.CONTENTS='UNDO'`,
  archrate:`SELECT ROUND(NVL(SUM(BLOCKS*BLOCK_SIZE),0)/1073741824,2) AS GB, COUNT(*) AS CNT FROM V$ARCHIVED_LOG WHERE FIRST_TIME>SYSDATE-1/24 AND DEST_ID=(SELECT MIN(DEST_ID) FROM V$ARCHIVED_LOG WHERE FIRST_TIME>SYSDATE-1/24)`,
  stats:   `SELECT s.OWNER AS OBJ, SUM(CASE WHEN s.STALE_STATS='YES' THEN 1 ELSE 0 END) AS STALE, SUM(CASE WHEN s.LAST_ANALYZED IS NULL THEN 1 ELSE 0 END) AS MISSING FROM DBA_TAB_STATISTICS s WHERE s.OBJECT_TYPE='TABLE' AND s.TABLE_NAME NOT LIKE 'BIN$%' AND s.OWNER IN (SELECT USERNAME FROM DBA_USERS WHERE ORACLE_MAINTAINED='N') AND NOT EXISTS (SELECT 1 FROM DBA_TABLES t WHERE t.OWNER=s.OWNER AND t.TABLE_NAME=s.TABLE_NAME AND t.TEMPORARY='Y') GROUP BY s.OWNER`,
  sjob:    `SELECT 'FAILED' AS K, COUNT(*) AS CNT, MAX(JOB_INFO) AS MSG FROM DBA_AUTOTASK_JOB_HISTORY WHERE CLIENT_NAME='auto optimizer stats collection' AND JOB_STATUS='FAILED' AND JOB_START_TIME>SYSTIMESTAMP-INTERVAL '1' DAY UNION ALL SELECT 'DISABLED', COUNT(*), NULL FROM DBA_AUTOTASK_CLIENT WHERE CLIENT_NAME='auto optimizer stats collection' AND STATUS='DISABLED'`,
  fbuse:   `SELECT FILE_TYPE AS OBJ, NVL(PERCENT_SPACE_USED,0) AS USED_PCT FROM V$FLASH_RECOVERY_AREA_USAGE WHERE FILE_TYPE='FLASHBACK LOG'`,
  rpoint:  `SELECT NAME AS OBJ, ROUND(SYSDATE-CAST(TIME AS DATE),1) AS DAYS, ROUND(NVL(STORAGE_SIZE,0)/1073741824,2) AS GB FROM V$RESTORE_POINT WHERE GUARANTEE_FLASHBACK_DATABASE='YES'`,
  rsr:     `SELECT VALUE AS V FROM V$SYSSTAT WHERE NAME='redo log space requests'`,
  dbsize:  `SELECT ROUND(SUM(BYTES)/1073741824,2) AS GB FROM V$DATAFILE`,
  evt:     `SELECT n.NAME AS OBJ, ROUND(MAX(m.TIME_WAITED / NULLIF(m.INTSIZE_CSEC, 0)), 2) AS AAS FROM V$EVENTMETRIC m JOIN V$EVENT_NAME n ON n.EVENT#=m.EVENT# WHERE n.WAIT_CLASS<>'Idle' GROUP BY n.NAME HAVING MAX(m.TIME_WAITED / NULLIF(m.INTSIZE_CSEC, 0)) > 0.5`,
  dgbroker:`SELECT DATABASE, ENABLED, STATUS FROM V$DG_BROKER_CONFIG`,
  fsfo:    `SELECT FS_FAILOVER_STATUS AS ST, FS_FAILOVER_OBSERVER_PRESENT AS OBS FROM V$DATABASE`,
  racnode: `SELECT TO_CHAR(THREAD#) AS OBJ, INSTANCE AS INST FROM V$THREAD WHERE ENABLED<>'DISABLED' AND STATUS<>'OPEN'`,
  gcstat:  `SELECT NAME, SUM(VALUE) AS V FROM GV$SYSSTAT WHERE NAME IN ('gc cr blocks received','gc cr block receive time','gc current blocks received','gc current block receive time','gc blocks lost') GROUP BY NAME`,
  racevict:`SELECT COUNT(*) AS CNT, MAX(MESSAGE_TEXT) AS MSG FROM V$DIAG_ALERT_EXT WHERE ORIGINATING_TIMESTAMP>SYSTIMESTAMP-INTERVAL '60' MINUTE AND REGEXP_LIKE(MESSAGE_TEXT,'ORA-(29740|29770)')`,
  defpwd:  `SELECT u.USERNAME AS OBJ FROM DBA_USERS_WITH_DEFPWD d JOIN DBA_USERS u ON u.USERNAME=d.USERNAME WHERE u.ACCOUNT_STATUS='OPEN' FETCH FIRST 100 ROWS ONLY`,
  uaudsysdba:`SELECT COUNT(*) AS CNT FROM UNIFIED_AUDIT_TRAIL WHERE ACTION_NAME='LOGON' AND RETURN_CODE=0 AND SYSTEM_PRIVILEGE_USED LIKE '%SYSDBA%' AND EVENT_TIMESTAMP>SYSTIMESTAMP-INTERVAL '60' MINUTE`,
  privs:   `SELECT GRANTEE||' has '||GRANTED_ROLE AS OBJ FROM DBA_ROLE_PRIVS WHERE GRANTED_ROLE IN ('DBA','PDB_DBA','SYSDBA','SYSOPER','SYSBACKUP','SYSDG','SYSKM') UNION ALL SELECT USERNAME||' has SYSDBA' FROM V$PWFILE_USERS WHERE SYSDBA='TRUE' FETCH FIRST 500 ROWS ONLY`,
  audsize: `SELECT ROUND(NVL(SUM(BYTES),0)/1073741824,2) AS GB FROM DBA_SEGMENTS WHERE (OWNER='SYS' AND SEGMENT_NAME IN ('AUD$','FGA_LOG$')) OR OWNER='AUDSYS'`,
  bkdur:   `SELECT INPUT_TYPE AS OBJ, COUNT(*) AS N, MAX(CASE WHEN RN=1 THEN ELAPSED_SECONDS END) AS LAST_SEC, ROUND(AVG(CASE WHEN RN>1 THEN ELAPSED_SECONDS END)) AS AVG_SEC, MAX(CASE WHEN RN=1 THEN OUTPUT_BYTES END) AS LAST_BYTES, ROUND(AVG(CASE WHEN RN>1 THEN OUTPUT_BYTES END)) AS AVG_BYTES FROM (SELECT INPUT_TYPE, ELAPSED_SECONDS, OUTPUT_BYTES, ROW_NUMBER() OVER (PARTITION BY INPUT_TYPE ORDER BY START_TIME DESC) AS RN FROM V$RMAN_BACKUP_JOB_DETAILS WHERE STATUS IN ('COMPLETED','COMPLETED WITH WARNINGS') AND START_TIME>SYSDATE-30 AND INPUT_TYPE IN ('DB FULL','DB INCR','ARCHIVELOG')) WHERE RN<=11 GROUP BY INPUT_TYPE`,
  archnb:  `SELECT COUNT(DISTINCT THREAD#||'-'||SEQUENCE#) AS CNT, ROUND((SYSDATE-MIN(FIRST_TIME))*24,1) AS OLDEST_H FROM V$ARCHIVED_LOG WHERE BACKUP_COUNT=0 AND DELETED='NO' AND STANDBY_DEST='NO' AND FIRST_TIME>SYSDATE-14`,
  cfauto:  `SELECT NVL(MAX(VALUE),'OFF') AS V FROM V$RMAN_CONFIGURATION WHERE NAME='CONTROLFILE AUTOBACKUP'`,
  registry:`SELECT COMP_ID AS OBJ, STATUS AS ST FROM DBA_REGISTRY WHERE STATUS NOT IN ('VALID','OPTION OFF','REMOVED','NO SCRIPT')`,
  sqlpatch:`SELECT TO_CHAR(p.PATCH_ID) AS OBJ, p.STATUS AS ST FROM DBA_REGISTRY_SQLPATCH p WHERE p.STATUS<>'SUCCESS' AND p.ACTION_TIME>SYSDATE-90 AND NOT EXISTS (SELECT 1 FROM DBA_REGISTRY_SQLPATCH q WHERE q.PATCH_ID=p.PATCH_ID AND q.ACTION=p.ACTION AND q.STATUS='SUCCESS' AND q.ACTION_TIME>p.ACTION_TIME)`,
  trace:   `SELECT COUNT(*) AS CNT, ROUND(NVL(SUM(BYTES),0)/1073741824,2) AS GB FROM V$DIAG_TRACE_FILE`,
  flsrc:   `SELECT NVL(USERHOST,'(unknown)') AS OBJ, COUNT(*) AS CNT, MAX(NVL(USERNAME,DBUSERNAME)) AS USR, MAX(NVL(CLIENT_PROGRAM_NAME,'')) AS PRG FROM UNIFIED_AUDIT_TRAIL WHERE ACTION_NAME='LOGON' AND RETURN_CODE<>0 AND EVENT_TIMESTAMP>SYSTIMESTAMP-INTERVAL '60' MINUTE GROUP BY USERHOST ORDER BY 2 DESC FETCH FIRST 5 ROWS ONLY`,
  tdewallet:`SELECT w.INST_ID, w.STATUS, w.WALLET_TYPE, (SELECT COUNT(*) FROM DBA_TABLESPACES WHERE ENCRYPTED='YES') + (SELECT COUNT(*) FROM DBA_ENCRYPTED_COLUMNS) AS ENC FROM GV$ENCRYPTION_WALLET w WHERE w.CON_ID = TO_NUMBER(SYS_CONTEXT('USERENV','CON_ID'))`,
  bgproc:  `SELECT INST_ID, NAME, CASE WHEN PADDR=HEXTORAW('00') THEN 0 ELSE 1 END AS RUN FROM GV$BGPROCESS WHERE NAME IN ('PMON','SMON','DBW0','LGWR','CKPT','MMON','RECO')`,
  archiver:`SELECT INST_ID, ARCHIVER FROM GV$INSTANCE`,
  spaceerr:`SELECT REGEXP_SUBSTR(MESSAGE_TEXT,'ORA-[0-9]+') AS CODE, COUNT(*) AS CNT, TO_CHAR(MAX(ORIGINATING_TIMESTAMP),'YYYY-MM-DD HH24:MI:SS') AS LAST_AT, MAX(SUBSTR(MESSAGE_TEXT,1,300)) AS MSG FROM V$DIAG_ALERT_EXT WHERE ORIGINATING_TIMESTAMP > SYSTIMESTAMP - INTERVAL '60' MINUTE AND REGEXP_LIKE(MESSAGE_TEXT,'ORA-0?16(5[0-5]|88)') GROUP BY REGEXP_SUBSTR(MESSAGE_TEXT,'ORA-[0-9]+')`,
  standbylog:`SELECT (SELECT COUNT(*) FROM V$STANDBY_LOG) AS SRL, (SELECT COUNT(*) FROM V$LOG) AS ORL, (SELECT COUNT(DISTINCT THREAD#) FROM V$LOG) AS THR, (SELECT MAX(BYTES) FROM V$LOG) AS ORL_BYTES, (SELECT MIN(BYTES) FROM V$STANDBY_LOG) AS SRL_BYTES, (SELECT COUNT(*) FROM V$ARCHIVE_DEST WHERE TARGET='STANDBY' AND STATUS NOT IN ('INACTIVE','DEFERRED')) AS DESTS FROM DUAL`,
  dgfinish:`SELECT NAME, VALUE FROM V$DATAGUARD_STATS WHERE NAME='apply finish time'`,
  dbservices:`SELECT s.NAME AS OBJ FROM DBA_SERVICES s WHERE s.NAME NOT LIKE 'SYS$%' AND s.NAME NOT LIKE '%XDB' AND NOT EXISTS (SELECT 1 FROM GV$ACTIVE_SERVICES a WHERE LOWER(a.NAME)=LOWER(s.NAME)) FETCH FIRST 50 ROWS ONLY`,
  controlfile:`SELECT (SELECT COUNT(*) FROM V$CONTROLFILE) AS CF, (SELECT COUNT(*) FROM (SELECT GROUP# FROM V$LOGFILE WHERE TYPE='ONLINE' GROUP BY GROUP# HAVING COUNT(*)<2)) AS RL1, (SELECT COUNT(*) FROM V$LOG) AS RL FROM DUAL`,
  indoubt: `SELECT LOCAL_TRAN_ID AS OBJ, STATE, ROUND((SYSDATE-NVL(FAIL_TIME,RETRY_TIME))*24,1) AS HRS FROM DBA_2PC_PENDING WHERE LOWER(STATE)='prepared' FETCH FIRST 50 ROWS ONLY`,
  forcelog:`SELECT d.FORCE_LOGGING AS FL, (SELECT COUNT(*) FROM V$ARCHIVE_DEST WHERE TARGET='STANDBY' AND STATUS NOT IN ('INACTIVE','DEFERRED')) AS STB FROM V$DATABASE d`,
  bct:     `SELECT b.STATUS, (SELECT COUNT(*) FROM V$RMAN_BACKUP_JOB_DETAILS WHERE INPUT_TYPE='DB INCR' AND START_TIME>SYSDATE-30) AS INCR FROM V$BLOCK_CHANGE_TRACKING b`,
  spparam: `SELECT NVL(SID,'*')||'.'||NAME AS OBJ, SUBSTR(VALUE,1,200) AS V FROM V$SPPARAMETER WHERE ISSPECIFIED='TRUE' AND SUBSTR(NAME,1,1)<>'_' UNION ALL SELECT '#SPFILE', VALUE FROM V$PARAMETER WHERE NAME='spfile'`,
};

// how often the heavier checks run (seconds); the cheap ones run every cycle
// the heavier views (scans of DBA_* / dictionary / audit data) run every 30 s at most; everything else runs every round. A query that proves slow on a database is spaced out automatically (see slowEvery).
const HEAVY_SEC = Math.max(0, Number(process.env.AGENT_HEAVY_SEC) || 0);        // 0 = every check runs at the agent interval you set (what 'Automatic' shows); set e.g. AGENT_HEAVY_SEC=30 to keep the heavy dictionary checks at 30 s or slower
const EVERY = {}; ['ts', 'temp', 'alertlog', 'sched', 'invalid', 'unusable', 'locked', 'expiry', 'flogin', 'backup', 'bkfail', 'incid', 'bjobs', 'dfail', 'suspended', 'asm', 'asmdisk', 'dfile', 'rmember', 'corrupt', 'cursors', 'longrun', 'pdb', 'dgerr'].forEach(k => { EVERY[k] = HEAVY_SEC; });
// slower tiers for the new heavy / slowly changing checks (a person can still set a faster 'Check every' on the check itself)
Object.assign(EVERY, { stats: 3600, sjob: 3600, defpwd: 3600, audsize: 3600, registry: 3600, sqlpatch: 3600, trace: 1800, bkdur: 1800, cfauto: 3600, archnb: 600, privs: 600, uaudsysdba: 300, racevict: 300, dbsize: 900, rpoint: 900, archrate: 300, fbuse: 120, evt: 0, flsrc: 300, tdewallet: 300, spaceerr: 300, standbylog: 900, dbservices: 120, controlfile: 3600, indoubt: 300, forcelog: 3600, bct: 3600, spparam: 600 });
// which raw query each check needs
const NEEDS = { tablespace: ['ts'], growth: ['ts'], temp: ['temp'], dgLag: ['dgstats'], dgDest: ['dgdest'], dgGap: ['dggap'], alertlog: ['alertlog'], redo: ['redo'], undo: ['undo'],
  scheduler: ['sched'], invalid: ['invalid'], unusable: ['unusable'], longrun: ['longrun'], cpu: ['sysm'], io: ['sysm'], load: ['sysm'], locked: ['locked'], expiry: ['expiry'],
  fra: ['fra'], asm: ['asm'], sessions: ['res'], processes: ['res'], blocking: ['blocked'], backup: ['backup'], backupFailed: ['bkfail'],
  archBacklog: ['archlog'], longTxn: ['ltxn'], deadlocks: ['dlk'], corruption: ['corrupt'], datafile: ['dfile'], redoMember: ['rmember'], logSync: ['logsync'], pga: ['pga'], bufferHit: ['sysm'], libraryHit: ['sysm'], hardParse: ['sysm'],
  osSwap: ['osswap'], waitClass: ['wclass'], limits: ['res'], cursors: ['cursors'], suspended: ['suspended'], dgErrors: ['dgerr'], dgApply: ['dgapply'], brokenJobs: ['bjobs'], dataFailure: ['dfail'], incident: ['incid'], asmDisk: ['asmdisk'], pdbStatus: ['pdb'], failedLogins: ['flogin'],
  undoUsage: ['undots'], tsFree: ['ts'], archRate: ['archrate'], statsStale: ['stats'], statsMissing: ['stats'], statsJob: ['sjob'], roleChange: ['inst'], flashbackUse: ['fbuse'], restorePoint: ['rpoint'],
  aas: ['sysm'], tps: ['sysm'], parseFail: ['sysm'], sharedPool: ['sysm'], redoSpace: ['rsr'], dbGrowth: ['dbsize'], topEvent: ['evt'], enqueueWait: ['evt'],
  dgTransportLag: ['dgstats'], dgApplyLag: ['dgstats'], dgBroker: ['dgbroker'], fsfo: ['fsfo'], racNode: ['racnode'], racLatency: ['gcstat'], racLost: ['gcstat'], racEviction: ['racevict'],
  defaultPwd: ['defpwd'], sysdbaLogin: ['uaudsysdba'], privGrant: ['privs'], auditSize: ['audsize'], backupDuration: ['bkdur'], backupSize: ['bkdur'], archNotBacked: ['archnb'], cfAutobackup: ['cfauto'], registry: ['registry'], sqlpatch: ['sqlpatch'], traceSize: ['trace'],
  tdeWallet: ['tdewallet'], bgProcess: ['bgproc'], archiverStuck: ['archiver'], spaceErrors: ['spaceerr'], standbyRedo: ['standbylog'], dgFinish: ['dgfinish'], dbServices: ['dbservices'], controlfileMirror: ['controlfile'], inDoubt: ['indoubt'], responseTime: ['inst'], forceLogging: ['forcelog'], blockChangeTracking: ['bct'], paramChange: ['spparam'], resmgrThrottle: ['evt'], failedLoginSource: ['flsrc'] };
// metrics that are sampled in every round (about every minute) so the Resource trends graphs can be live; all others keep one point per 15 minutes
// Server-memory basis: 'free' = "free" column of `free` (used % = 100 - free %); 'available' = MemAvailable (free + reclaimable cache). Keep same as CAP_MEM_BASIS in the dashboard.
const OSMEM_BASIS = 'free';
const LIVE_METRICS = new Set(['cpu', 'load', 'io', 'pga', 'osSwap', 'hostCpu', 'osMem', 'hostIowait', 'sessions', 'processes', 'bufferHit', 'libraryHit', 'logSync', 'fsUsed', 'asm', 'tpsRate']);
// keeps every point of the last 6 hours, one per 5 minutes up to 2 days, one per 15 minutes up to 7 days; older points are dropped
function thinSeries(arr, now) {
  const out = []; let lastT = 0;
  for (const p of arr) { const age = now - p[0]; if (age > 7 * 86400000) continue; const gap = age <= 6 * 3600000 ? 0 : age <= 2 * 86400000 ? 300000 : 900000; if (!out.length || p[0] - lastT >= gap) { out.push(p); lastT = p[0]; } }
  return out;
}
// the host (OS) is read this often; the 5 second vmstat sample is part of it
const HOST_EVERY = Math.max(30, Number(process.env.AGENT_HOST_SEC) || 30) * 1000;
// ── the agent must stay light: it may never add to a spike on the database or on its server ──
const FLOOR_SEC = Math.max(0, Number(process.env.AGENT_FLOOR_SEC) || 0);                // light queries run every round (at the interval you set); raise this to space them out
const PROTECT_ENABLED = /^(on|1|true|yes)$/i.test(String(process.env.AGENT_PROTECT || '').trim());   // default OFF: all checks keep running even when the database/server is busy (still limited to AGENT_MAX_CONN queries at a time and 20 s per query). Set AGENT_PROTECT=on to let the agent step back to one cheap query when CPU/memory is very high
const MAX_CONN = Math.min(4, Math.max(1, Math.round(Number(process.env.AGENT_MAX_CONN) || 2)));   // at most this many agent queries run at the same time, over ALL databases (they use the dashboard's connection pool)
const QUERY_MS = 20000;                                                                  // a single agent query is cancelled inside Oracle after this long
const PROTECT_ON = [90, 95, 95], PROTECT_OFF = [85, 90, 90];                            // database CPU %, server CPU %, server memory %: above 'on' the agent does the bare minimum until it falls below 'off'
const hasOwn = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
const BADKEY = new Set(['__proto__', 'constructor', 'prototype']);
// a number typed by a person: empty / null / '' must NOT become 0 (that would make every tablespace critical)
const numIn = v => (typeof v === 'number' || (typeof v === 'string' && v.trim() !== '')) ? Number(v) : NaN;
const MIN_INTERVAL = Math.max(1, Number(process.env.AGENT_MIN_INTERVAL_SEC) || 10);        // the agent never checks more often than this (every round runs ~15 light queries per database)
// checks where a LOWER number is worse (days left): warn >= crit
const LOWER_WORSE = new Set(['growth', 'expiry', 'bufferHit', 'libraryHit', 'tsFree', 'sharedPool', 'backupSize']);
// events and slow checks (run every 5-60 min): act on the FIRST sighting / first healthy run instead of waiting for several slow runs
const ONE_SHOT = new Set(['hostListener', 'hostReboot', 'suspended', 'dgErrors', 'dgApply', 'brokenJobs', 'dataFailure', 'incident', 'asmDisk', 'pdbStatus', 'failedLogins', 'corruption', 'datafile', 'redoMember', 'archiveMode', 'alertlog', 'uptime', 'scheduler', 'locked', 'expiry', 'invalid', 'unusable', 'undo', 'dgDest', 'roleChange', 'restorePoint', 'statsJob', 'listenerReach', 'dgBroker', 'fsfo', 'racNode', 'racEviction', 'defaultPwd', 'privGrant', 'cfAutobackup', 'registry', 'sqlpatch', 'archNotBacked', 'sysdbaLogin', 'auditSize', 'traceSize', 'statsStale', 'statsMissing', 'backupDuration', 'failedLoginSource', 'clusterware', 'votingDisk', 'ocrBackup', 'listenerServices', 'tdeWallet', 'bgProcess', 'archiverStuck', 'spaceErrors', 'standbyRedo', 'dbServices', 'controlfileMirror', 'inDoubt', 'forceLogging', 'blockChangeTracking', 'paramChange', 'osKernel', 'fsReadonly', 'diskPath', 'backupSize', 'dbGrowth', 'archRate']);
const PCT_CHECKS = new Set(['tablespace', 'fra', 'asm', 'sessions', 'processes', 'temp', 'cpu', 'pga', 'limits', 'cursors', 'osSwap', 'fsUsed', 'fsInodes', 'osMem', 'hostCpu', 'hostIowait', 'archBacklog', 'bufferHit', 'libraryHit', 'undoUsage', 'flashbackUse', 'sharedPool', 'osFds', 'osThreads']);

// version 2 = best-practice thresholds. Values a person did not change (still equal to the old v1 defaults) are upgraded once.
const DEFAULTS_VERSION = 4;
const OLD_V1 = { asm: [85, 95], sessions: [85, 95], processes: [85, 95], growth: [14, 3], redo: [30, 60], io: [30, 100], load: [1.5, 3], expiry: [14, 3] };

const DEFAULT_CONFIG = {
  defaultsVersion: DEFAULTS_VERSION,
  webhook: { enabled: false, url: '', format: 'generic' },     // optional chat / ticket notification (Slack, Teams or any URL that accepts JSON)
  enabled: true,
  intervalSec: 60,
  databases: [],                  // ids of the databases to monitor (explicit choice)
  emails: '',                     // comma separated
  repeatCriticalMin: 0,           // re-send a still-open CRITICAL after this many minutes (0 = never; no screen option)
  confirmations: 1,               // a problem is alerted on the FIRST sighting (raise it to 2+ only if single bad readings cause false alarms)
  clearAfter: 2,                  // …and be gone this many cycles in a row before it is cleared
  timezone: 'Asia/Kolkata',
  muted: {},                      // dbId -> epoch ms until which the database is in maintenance (no checks, no mails)
  custom: [],                     // own checks (like OEM metric extensions): [{id,name,sql,dir:'high'|'low',warn,crit,unit,everySec,enabled,dbs:['*'|ids]}]; the read-only SELECT returns a number (column VALUE) and optionally a name (column OBJ)
  objRules: [],                   // per object: [{db:'*'|id,check:'tablespace'|'temp'|'fra'|'asm'|'growth',object,ignore,warn,crit}]  own limits for one tablespace / disk group, or ignore it
  routing: { dbEmails: {}, criticalOnlyEmails: '' },   // extra recipients: per database (all alerts of that database) and critical-only addresses (CRITICAL alerts of every database)
  report: { enabled: false, frequency: 'daily', hour: 8, emails: '' },   // summary e-mail: daily, or weekly on Monday, at this hour (configured time zone); empty emails = the main addresses
  hosts: {},                      // OS access per database: { dbId: { enabled, host, port, user, keyFile, hostKey, listenerLog } } - SSH with a key file, read-only commands only
  blackouts: [],                  // recurring maintenance windows: [{id,db:'*'|id,days:[0-6],from:'22:00',to:'23:30',enabled,note}]  (in the configured time zone)
  overrides: {},                  // dbId -> { checks:{ name:{enabled,warn,crit} } }   per-database thresholds on top of the defaults
  escalation: { afterMin: 0, emails: '' },   // CRITICAL still open and un-acknowledged after N minutes -> also mail these people (0 = off)
  checks: {
    availability: { enabled: true },
    tablespace:   { enabled: true,  warn: 85, crit: 95 },
    fra:          { enabled: true,  warn: 80, crit: 90 },
    asm:          { enabled: true,  warn: 80, crit: 90 },
    sessions:     { enabled: true,  warn: 80, crit: 90 },     // % of the SESSIONS limit
    processes:    { enabled: true,  warn: 80, crit: 90 },     // % of the PROCESSES limit
    blocking:     { enabled: true,  warn: 1,  crit: 300 },    // warn: sessions blocked >= 60 s ; crit: longest wait (seconds)
    backup:       { enabled: false, warn: 26, crit: 50 },     // hours since last successful DB backup (off by default: needs RMAN)
    backupFailed: { enabled: false },
    temp:         { enabled: true,  warn: 90, crit: 98 },     // temporary tablespace used %
    growth:       { enabled: true,  warn: 30, crit: 7 },      // days until a tablespace is full (agent's own trend, needs >= 12 h of samples)
    dgLag:        { enabled: true,  warn: 300, crit: 900 },   // standby apply/transport lag, seconds (only on a standby)
    dgDest:       { enabled: true },                          // archive destination in ERROR (local or standby)
    dgGap:        { enabled: true },                          // archive gap on a standby
    alertlog:     { enabled: true },                          // ORA-00600/07445/04030/04031/01578/00603/00494/01157/00257 in the last 60 min (12c+)
    redo:         { enabled: true,  warn: 20, crit: 60 },     // redo log switches in the last hour
    undo:         { enabled: true,  warn: 5 },                // snapshot-too-old (ORA-01555) count in last hour; any "no space" error is CRITICAL
    scheduler:    { enabled: true,  warn: 1,  crit: 3 },      // failed scheduler runs of one job in the last hour
    invalid:      { enabled: false, warn: 5,  crit: 50 },     // invalid objects per application schema
    unusable:     { enabled: true,  warn: 1,  crit: 10 },     // unusable indexes per application schema
    longrun:      { enabled: true,  warn: 60, crit: 240 },    // user session ACTIVE for this many minutes
    cpu:          { enabled: true,  warn: 85, crit: 95 },     // host CPU % (60 s average)
    io:           { enabled: true,  warn: 20, crit: 50 },    // average single-block read latency, ms
    load:         { enabled: true,  warn: 1, crit: 2 },     // average active sessions / cpu_count
    uptime:       { enabled: true,  warn: 15 },               // alert for this many minutes after an instance restart
    locked:       { enabled: true },                          // accounts locked by the failed-login limit (LOCKED(TIMED))
    expiry:       { enabled: true,  warn: 14, crit: 7 },      // days until an application account's password expires
    archBacklog:  { enabled: true,  warn: 50, crit: 100 },    // % of the non-current redo log groups still waiting to be archived (100% = database is about to hang)
    longTxn:      { enabled: true,  warn: 60, crit: 240 },    // minutes the oldest open (uncommitted) transaction has been open
    deadlocks:    { enabled: true,  warn: 1,  crit: 5 },      // deadlocks in the last hour (agent's own counter delta)
    corruption:   { enabled: true },                          // any block listed in V$DATABASE_BLOCK_CORRUPTION
    datafile:     { enabled: true },                          // datafile needs recovery / is offline
    redoMember:   { enabled: true },                          // redo log member INVALID (lost redundancy)
    archiveMode:  { enabled: true },                          // primary database running in NOARCHIVELOG mode
    logSync:      { enabled: true,  warn: 20, crit: 100 },    // average 'log file sync' wait, ms (commit speed)
    pga:          { enabled: true,  warn: 85, crit: 95 },     // % of PGA_AGGREGATE_LIMIT in use (12c+)
    bufferHit:    { enabled: false, warn: 90, crit: 80 },     // buffer cache hit ratio % (lower is worse) - off by default, noisy on small/idle databases
    libraryHit:   { enabled: false, warn: 95, crit: 90 },     // library cache hit ratio % (lower is worse) - off by default
    hardParse:    { enabled: false, warn: 100, crit: 500 },   // hard parses per second - off by default
    waitClass:    { enabled: true,  warn: 5,  crit: 10 },     // average number of sessions waiting in one wait class (User I/O, Concurrency, Commit, Application ...)
    limits:       { enabled: true,  warn: 80, crit: 90 },     // % of other resource limits (transactions, enqueue locks/resources, dml locks, parallel/shared servers)
    cursors:      { enabled: true,  warn: 80, crit: 95 },     // % of OPEN_CURSORS used by the busiest session (prevents ORA-01000)
    suspended:    { enabled: true },                          // session suspended by a space error (resumable)
    dgErrors:     { enabled: true },                          // Error/Fatal messages in V$DATAGUARD_STATUS in the last hour
    dgApply:      { enabled: true },                          // physical standby: redo apply (MRP) not running
    brokenJobs:   { enabled: true },                          // BROKEN DBMS_JOB / scheduler job
    dataFailure:  { enabled: true },                          // open failure found by the Data Recovery Advisor
    incident:     { enabled: true },                          // new ADR diagnostic incident (ORA-600 / crash ...) in the last hour
    asmDisk:      { enabled: true },                          // ASM disk offline / not normal
    pdbStatus:    { enabled: true },                          // pluggable database MOUNTED (not open)
    osSwap:       { enabled: true,  warn: 50, crit: 80 },     // % of swap in use on the database host (from V$OSSTAT, no host access needed)
    fsUsed:       { enabled: true,  warn: 85, crit: 95 },     // % full of each filesystem on the database host (needs Host access)
    fsInodes:     { enabled: true,  warn: 85, crit: 95 },     // % of inodes used per filesystem (needs Host access)
    osMem:        { enabled: true,  warn: 90, crit: 95 },     // % of host memory in use, reclaimable cache not counted (needs Host access)
    hostCpu:      { enabled: true,  warn: 90, crit: 98 },     // host CPU busy % (needs Host access)
    hostIowait:   { enabled: true,  warn: 30, crit: 50 },     // host CPU waiting for disk % (needs Host access)
    hostListener: { enabled: true },                          // no listener process on the host (needs Host access)
    listenerErrors:{ enabled: true, warn: 10, crit: 100 },    // TNS- errors written to listener.log in the last hour (needs Host access + listener log path)
    hostLoad:     { enabled: true,  warn: 2,  crit: 4 },      // 5-minute load average per CPU (Linux/Unix, needs Host access)
    netErrors:    { enabled: false, warn: 10, crit: 1000 },   // network errors + dropped packets per interface in the last hour (Linux, needs Host access)
    ntpDrift:     { enabled: false, warn: 100, crit: 1000 },  // clock offset in ms from chrony / ntpd (Linux, needs Host access and chronyc or ntpq)
    diskLatency:  { enabled: false, warn: 20, crit: 50 },     // average wait per I/O in ms of a disk during a 5 s sample (Linux, needs Host access)
    hostReboot:   { enabled: true },                          // host restarted in the last 15 minutes (needs Host access)
    failedLogins: { enabled: false, warn: 10, crit: 50 },
    undoUsage:    { enabled: true,  warn: 90, crit: 98 },     // % of the undo tablespace in use (undo often sits at 90%+ because old undo is kept until its space is needed, so the limits are high)
    tsFree:       { enabled: false, warn: 10, crit: 2 },      // GB free (incl. autoextend room) in a tablespace that is at least 80% full (lower is worse)
    archRate:     { enabled: false, warn: 50, crit: 150 },    // GB of archive logs written in the last hour
    statsStale:   { enabled: false, warn: 100, crit: 1000 },  // tables with stale optimizer statistics per application schema (checked hourly)
    statsMissing: { enabled: false, warn: 1,  crit: 50 },     // tables never analyzed per application schema (checked hourly)
    statsJob:     { enabled: false },                         // automatic statistics job failed / disabled
    listenerReach:{ enabled: true,  warn: 500, crit: 2000 },  // time (ms) to open a TCP connection to the listener from the dashboard server; no answer = CRITICAL
    roleChange:   { enabled: true,  warn: 60 },               // switchover / failover / open-mode change; shown for this many minutes
    flashbackUse: { enabled: false, warn: 70, crit: 90 },     // % of the recovery area used by flashback logs
    restorePoint: { enabled: true,  warn: 3,  crit: 7 },      // days since a guaranteed restore point was created (it keeps flashback logs forever)
    aas:          { enabled: false, warn: 16, crit: 32 },     // average active sessions (DB time per second), absolute
    tps:          { enabled: false, warn: 5000, crit: 20000 },// user transactions per second
    parseFail:    { enabled: false, warn: 1,  crit: 10 },     // parse failures per second
    sharedPool:   { enabled: false, warn: 10, crit: 5 },      // % of the shared pool free (lower is worse)
    redoSpace:    { enabled: false, warn: 50, crit: 500 },    // redo log space requests in the last hour (agent's own counter delta)
    dbGrowth:     { enabled: false, warn: 50, crit: 200 },    // GB per day the database grows (agent's own trend, needs >= 12 h of samples)
    topEvent:     { enabled: false, warn: 5,  crit: 10 },     // average sessions waiting on one wait event (not enq:)
    enqueueWait:  { enabled: true,  warn: 3,  crit: 8 },      // average sessions waiting on one enqueue (enq: TX, TM, ...)
    dgTransportLag:{ enabled: false, warn: 300, crit: 900 },  // transport lag only, seconds (the normal Data Guard lag check already covers both lags)
    dgApplyLag:   { enabled: false, warn: 300, crit: 900 },   // apply lag only, seconds
    dgBroker:     { enabled: true },                          // Data Guard Broker configuration disabled / in error (nothing happens when the broker is not used)
    fsfo:         { enabled: true },                          // Fast-Start Failover not ready / observer missing / reinstate required (nothing happens when FSFO is off)
    racNode:      { enabled: true },                          // RAC: a redo thread is enabled but its instance is not running
    racLatency:   { enabled: false, warn: 5,  crit: 20 },     // RAC: average global cache block receive time, ms
    racLost:      { enabled: false, warn: 1,  crit: 100 },    // RAC: global cache blocks lost in the last hour
    racEviction:  { enabled: true },                          // RAC: node eviction (ORA-29740 / ORA-29770) in the alert log in the last hour
    defaultPwd:   { enabled: true },                          // open account that still has a default password
    sysdbaLogin:  { enabled: false, warn: 3, crit: 20 },      // SYSDBA logins in the last hour (needs unified auditing; off by default)
    privGrant:    { enabled: false, warn: 24 },               // new DBA / SYSDBA grant since the agent last looked; shown for this many hours
    auditSize:    { enabled: false, warn: 10, crit: 50 },     // GB used by the audit trail tables
    backupDuration:{ enabled: false, warn: 1.5, crit: 2.5 },  // last RMAN backup took this many times longer than the average of the earlier ones
    backupSize:   { enabled: false, warn: 0.5, crit: 0.2 },   // last RMAN backup wrote this fraction of the usual size or less (lower is worse)
    archNotBacked:{ enabled: false, warn: 6,  crit: 24 },     // hours since the oldest archived log that has no backup was created
    cfAutobackup: { enabled: false },                         // RMAN control file autobackup is OFF
    registry:     { enabled: true },                          // DBA_REGISTRY component not VALID (failed upgrade / patch)
    sqlpatch:     { enabled: false },                         // datapatch run that ended with errors or never finished (last 90 days)
    failedLoginSource:{ enabled: false, warn: 20, crit: 100 }, // failed logins in the last hour coming from ONE client machine (needs unified auditing; off by default)
    clusterware:  { enabled: false },                         // Clusterware daemons (CRS / CSS / EVM) not online - crsctl check cluster -all (Linux, Host access + Oracle/Grid home)
    votingDisk:   { enabled: false },                         // a voting disk is OFFLINE - crsctl query css votedisk (Linux, Host access + Oracle/Grid home)
    ocrBackup:    { enabled: false, warn: 12, crit: 48 },     // hours since the newest OCR backup - ocrconfig -showbackup (Linux, Host access + Oracle/Grid home)
    listenerServices:{ enabled: false },                      // the listener has no registered service, or a service is BLOCKED - lsnrctl status (Linux, Host access + Oracle/Grid home)
    tdeWallet:    { enabled: true },                          // TDE wallet closed / no master key while the database has encrypted data
    bgProcess:    { enabled: true },                          // a mandatory background process (PMON SMON DBW0 LGWR CKPT MMON RECO) is not running
    archiverStuck:{ enabled: true },                          // archiver FAILED (or STOPPED on an ARCHIVELOG primary)
    spaceErrors:  { enabled: true,  warn: 1, crit: 5 },       // ORA-1650..1655 / 1688 (segment cannot extend) in the alert log in the last hour
    standbyRedo:  { enabled: false },                         // standby redo logs missing / fewer than Oracle recommends / smaller than the online logs (Data Guard)
    dgFinish:     { enabled: false, warn: 600, crit: 3600 },  // standby: estimated seconds to finish applying the redo it already received
    dbServices:   { enabled: false },                         // a database service that is defined but not running (primary only)
    controlfileMirror:{ enabled: false },                     // only one control file, or redo log groups with only one member
    inDoubt:      { enabled: true,  warn: 1, crit: 24 },      // distributed transaction stuck in PREPARED state for this many hours
    responseTime: { enabled: false, warn: 2000, crit: 10000 },// ms the agent's own light query needs on its pooled connection (not a true login time)
    forceLogging: { enabled: false },                         // FORCE LOGGING is off while a standby database is configured
    blockChangeTracking:{ enabled: false },                   // block change tracking is off although incremental backups run (Enterprise Edition feature)
    paramChange:  { enabled: false, warn: 24 },               // an spfile parameter was added / changed / reset since the agent last looked; shown for this many hours
    resmgrThrottle:{ enabled: false, warn: 1, crit: 5 },      // average sessions waiting because Resource Manager limits their CPU / I/O
    osKernel:     { enabled: true,  warn: 1, crit: 3 },       // OOM-killer kills / disk I/O errors in the kernel log in the last hour (Linux, needs Host access and permission to run dmesg)
    fsReadonly:   { enabled: true },                          // a local filesystem (ext4/xfs/btrfs...) is mounted read-only (Linux, needs Host access)
    diskPath:     { enabled: true },                          // a SCSI disk / multipath path is offline or failed (Linux, needs Host access)
    osFds:        { enabled: true,  warn: 80, crit: 90 },     // % of the system-wide file handles in use (Linux, needs Host access)
    osThreads:    { enabled: true,  warn: 80, crit: 90 },     // % of the system / user thread limit in use (Linux, needs Host access)
    traceSize:    { enabled: false, warn: 10, crit: 50 },     // GB of trace files in the ADR     // failed logins in the last hour (needs unified auditing; off by default: audit trail can be big)
  },
};

const clone = o => JSON.parse(JSON.stringify(o));
const esc = s => String(s == null ? '' : s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const num = v => (v === null || v === undefined || v === '' || isNaN(Number(v))) ? null : Number(v);
const up = r => { const o = {}; for (const k of Object.keys(r || {})) o[k.toUpperCase()] = r[k]; return o; };
const sevRank = s => s === 'CRITICAL' ? 2 : s === 'WARNING' ? 1 : 0;
// value of one row of an own (custom) check: column VALUE, else the first numeric column that is not OBJ
function custValue(row) {
  if (!row) return null; const r = up(row);
  if (r.VALUE !== undefined && r.VALUE !== null) return num(r.VALUE);
  for (const k of Object.keys(r)) if (k !== 'OBJ' && num(r[k]) !== null) return num(r[k]);
  return null;
}
// recurring maintenance windows: is this database inside one right now (in cfg.timezone)? -> { id, note, until } | null
function activeBlackout(cfg, dbId, now) {
  let lp;
  try {
    const p = {}; new Intl.DateTimeFormat('en-US', { timeZone: cfg.timezone, weekday: 'short', hour: '2-digit', minute: '2-digit', hourCycle: 'h23' }).formatToParts(new Date(now)).forEach(x => { p[x.type] = x.value; });
    lp = { day: ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'].indexOf(p.weekday), min: (+p.hour) * 60 + (+p.minute) };
  } catch (e) { return null; }
  const toMin = s => { const m = /^(\d{1,2}):(\d{2})$/.exec(String(s || '')); return m ? (+m[1]) * 60 + (+m[2]) : null; };
  for (const b of cfg.blackouts || []) {
    if (!b.enabled || !(b.db === '*' || String(b.db) === String(dbId))) continue;
    const f = toMin(b.from), t = toMin(b.to), days = b.days || []; if (f === null || t === null || f === t) continue;
    const on = f < t ? days.includes(lp.day) && lp.min >= f && lp.min < t : (days.includes(lp.day) && lp.min >= f) || (days.includes((lp.day + 6) % 7) && lp.min < t);
    if (on) return { id: b.id, note: b.note || '', until: now + (((t - lp.min + 1440) % 1440) || 1440) * 60000 };
  }
  return null;
}
// alert timeline (like the OEM incident history): what happened, when and by whom; the first entry (OPENED) is always kept
function hist(a, type, by, note, at) { (a.history || (a.history = [])).push({ at: at || Date.now(), type, by: by || 'agent', note: note ? String(note).slice(0, 500) : '' }); if (a.history.length > 100) a.history.splice(1, a.history.length - 100); }

// ════════════ pure logic (unit-tested without any database) ════════════════════════════════

function levelFor(value, warn, crit) {
  if (value === null) return null;
  if (value >= crit) return 'CRITICAL';
  if (value >= warn) return 'WARNING';
  return null;
}

// raw: { inst, ts, fra, asm, res, blocked, backup, bkfail }  each = rows array | {error:'...'} | undefined (not run)
// returns { findings:[...], unknown:Set<checkId>, errors:{checkId:msg} }
function levelLow(value, warn, crit) {          // lower is worse (days left)
  if (value === null) return null;
  if (value <= crit) return 'CRITICAL';
  if (value <= warn) return 'WARNING';
  return null;
}
// '+00 00:01:05' (interval day to second) -> seconds ; null when empty/unparsable
function lagSeconds(v) {
  const m = String(v == null ? '' : v).trim().match(/^([+-]?)(\d+) (\d+):(\d+):(\d+)/);
  if (!m) return null;
  const sec = (+m[2]) * 86400 + (+m[3]) * 3600 + (+m[4]) * 60 + (+m[5]);
  return m[1] === '-' ? -sec : sec;
}
// days until 100% from the agent's own samples [[t,pct],...]; null = no growth / not enough data
function forecastDays(points, now) {
  const pts = (points || []).filter(p => now - p[0] <= 72 * 3600000);
  if (pts.length < 8 || pts[pts.length - 1][0] - pts[0][0] < 12 * 3600000) return null;
  const n = pts.length, t0 = pts[0][0];
  let sx = 0, sy = 0, sxx = 0, sxy = 0;
  for (const [t, y] of pts) { const x = (t - t0) / 86400000; sx += x; sy += y; sxx += x * x; sxy += x * y; }
  const den = n * sxx - sx * sx; if (den === 0) return null;
  const slope = (n * sxy - sx * sy) / den;              // percent per day
  if (!(slope > 0.05)) return null;                      // flat or shrinking
  const cur = pts[pts.length - 1][1];
  return Math.max(0, Math.round((100 - cur) / slope * 10) / 10);
}
// GB per day from the agent's own samples [[t,gb],...] of the last 3 days; null = not enough data
function slopePerDay(points, now) {
  const pts = (points || []).filter(p => now - p[0] <= 72 * 3600000);
  if (pts.length < 6 || pts[pts.length - 1][0] - pts[0][0] < 12 * 3600000) return null;
  const n = pts.length, t0 = pts[0][0]; let sx = 0, sy = 0, sxx = 0, sxy = 0;
  for (const [t, y] of pts) { const x = (t - t0) / 86400000; sx += x; sy += y; sxx += x * x; sxy += x * y; }
  const den = n * sxx - sx * sx; if (den === 0) return null;
  return Math.max(0, Math.round((n * sxy - sx * sy) / den * 10) / 10);
}
// plain-language suggestions shown with the alert (to be reviewed by a DBA - the agent never runs them)
function fixFor(check, obj) {
  const o = obj || '<name>';
  const F = {
    undoUsage: `Check who uses undo: SELECT s.username, t.used_ublk FROM v$transaction t JOIN v$session s ON s.taddr=t.addr ORDER BY 2 DESC; then add a datafile to ${o} or tune UNDO_RETENTION.`,
    tsFree: `Add space to ${o}: ALTER TABLESPACE ${o} ADD DATAFILE SIZE 10G AUTOEXTEND ON; or raise MAXSIZE of its datafiles; check the file system / ASM has the room.`,
    archRate: 'Find what generates the redo: SELECT sql_id, executions FROM v$sqlarea ORDER BY buffer_gets DESC (a bulk load, a loop or an index rebuild?), and check the archive destination / FRA has space.',
    statsStale: `Gather statistics for schema ${o} in a quiet window: EXEC DBMS_STATS.GATHER_SCHEMA_STATS('${o}', options=>'GATHER STALE'); (check that the automatic stats job is enabled first).`,
    statsMissing: `Gather statistics for the tables of ${o} that were never analyzed: EXEC DBMS_STATS.GATHER_SCHEMA_STATS('${o}', options=>'GATHER EMPTY');`,
    statsJob: 'Check DBA_AUTOTASK_JOB_HISTORY and DBA_AUTOTASK_CLIENT; re-enable with EXEC DBMS_AUTO_TASK_ADMIN.ENABLE(client_name=>\'auto optimizer stats collection\', operation=>NULL, window_name=>NULL);',
    listenerReach: 'Check the listener on the server (lsnrctl status), the host firewall / network path between the dashboard server and the database server, and the listener load.',
    roleChange: 'Confirm that the switchover / failover / open-mode change was planned (V$DATABASE, V$DATAGUARD_STATUS, alert log); point the applications and the standby configuration to the new primary.',
    flashbackUse: 'Check V$FLASHBACK_DATABASE_STAT and DB_FLASHBACK_RETENTION_TARGET; lower the retention, enlarge DB_RECOVERY_FILE_DEST_SIZE or drop old restore points.',
    restorePoint: `If ${o} is no longer needed: DROP RESTORE POINT ${o}; (it keeps all flashback logs until it is dropped).`,
    aas: 'Look at what the sessions wait for (V$ACTIVE_SESSION_HISTORY needs Diagnostics Pack; otherwise V$SESSION by event) and at the top SQL by elapsed time.',
    tps: 'A jump in commits per second: check which application or batch job started (V$SESSION by program / module).',
    parseFail: 'Failing parses: find the SQL with errors (alert log, the application log, V$SQL_SHARED_CURSOR) - often a missing object or a privilege problem after a deployment.',
    sharedPool: 'Check for literal-SQL (many similar statements in V$SQLAREA), consider CURSOR_SHARING=FORCE as a stop-gap or raise SHARED_POOL_SIZE; look at V$SGA_RESIZE_OPS.',
    redoSpace: 'Increase LOG_BUFFER and/or the size of the redo log files; check that the redo disk is fast and that archiving keeps up.',
    dbGrowth: 'Find what grows: SELECT owner, segment_name, ROUND(bytes/1048576) mb FROM dba_segments ORDER BY bytes DESC FETCH FIRST 20 ROWS ONLY; plan storage for the new rate.',
    topEvent: `Find the sessions and SQL waiting on "${o}": SELECT sid, sql_id, p1, p2, p3 FROM v$session WHERE event='${o}';`,
    enqueueWait: `Sessions wait on ${o}: find the holder with the blocking-sessions query (V$SESSION.BLOCKING_SESSION), ask the owner to commit/rollback; check for unindexed foreign keys when it is TM.`,
    dgTransportLag: 'Check the network to the standby, V$ARCHIVE_DEST_STATUS and the alert log of the primary.',
    dgApplyLag: 'Check that managed recovery (MRP) is running on the standby, its I/O and CPU, and V$DATAGUARD_STATS / V$RECOVERY_PROGRESS.',
    dgBroker: 'Run DGMGRL: SHOW CONFIGURATION; SHOW DATABASE VERBOSE <name>; read the broker log (drc<SID>.log) and fix the error shown.',
    fsfo: 'Run DGMGRL: SHOW FAST_START FAILOVER; start the observer on its host (START OBSERVER) or reinstate the old primary (REINSTATE DATABASE).',
    racNode: `Check the cluster: crsctl check cluster -all; srvctl status database -d <db>; look at the clusterware and alert logs of the node of redo thread ${o}.`,
    racLatency: 'Check the private interconnect: network errors / drops on the interconnect NICs, MTU / jumbo frames, switch load, and the busiest instance (gc waits).',
    racLost: 'Lost blocks point to network problems on the interconnect: check NIC error counters, cables / switch ports, MTU and UDP buffers (netstat -s).',
    racEviction: 'A node was evicted: read the clusterware logs (ocssd.log, crsd.log) and the alert logs of all nodes; check interconnect, load and time sync.',
    defaultPwd: `Change the password: ALTER USER ${o} IDENTIFIED BY "<new strong password>"; or lock the account if it is not needed (ALTER USER ${o} ACCOUNT LOCK;).`,
    sysdbaLogin: 'Check who connected as SYSDBA: SELECT os_username, userhost, event_timestamp FROM unified_audit_trail WHERE system_privilege_used LIKE \'%SYSDBA%\' ORDER BY event_timestamp DESC; confirm that these were planned.',
    privGrant: 'Check who granted it: SELECT * FROM dba_role_privs WHERE granted_role=\'DBA\'; and the audit trail. Revoke it if it was not approved.',
    auditSize: 'Purge old audit records with DBMS_AUDIT_MGMT (set a last-archive timestamp and CLEAN_AUDIT_TRAIL) and schedule a regular purge job.',
    backupDuration: 'Look at the RMAN log of the last run (V$RMAN_OUTPUT), disk / network speed, and whether something else heavy ran at the same time.',
    backupSize: 'A much smaller backup than usual can mean files were skipped: check the RMAN log (V$RMAN_OUTPUT) and the backup scope / exclusions.',
    archNotBacked: 'Back up the archived logs: RMAN> BACKUP ARCHIVELOG ALL; and check the backup schedule.',
    cfAutobackup: 'RMAN> CONFIGURE CONTROLFILE AUTOBACKUP ON;',
    registry: `Recompile and check the component: @?/rdbms/admin/utlrp.sql; SELECT comp_id, status FROM dba_registry; check the upgrade / datapatch log for ${o}.`,
    sqlpatch: 'Run $ORACLE_HOME/OPatch/datapatch -verbose and read the log under $ORACLE_BASE/cfgtoollogs/sqlpatch.',
    failedLoginSource: `Many failed logins come from ${o}: find the program / user (UNIFIED_AUDIT_TRAIL.CLIENT_PROGRAM_NAME), fix the password in that application or block the machine (listener valid-node checking / firewall) if it is an attack.`,
    clusterware: 'Check the cluster on that node: crsctl check cluster -all; crsctl stat res -t; read the Clusterware alert log ($GRID_HOME/log/<node>/alert<node>.log) and start the stack (crsctl start cluster).',
    votingDisk: 'A voting disk is offline: crsctl query css votedisk; check the ASM diskgroup / storage path; with fewer than a majority of voting disks the node is evicted.',
    ocrBackup: 'OCR backups are old or missing: ocrconfig -showbackup; check that the OCR automatic backup runs (CRS must be up) and take a manual one: ocrconfig -manualbackup.',
    listenerServices: 'Check the listener: lsnrctl status; ALTER SYSTEM REGISTER; and that local_listener / remote_listener point to this listener. A BLOCKED service means the instance is not accepting connections.',
    tdeWallet: 'Open the wallet: ADMINISTER KEY MANAGEMENT SET KEYSTORE OPEN IDENTIFIED BY "<password>"; (or configure an auto-login wallet). Until then encrypted data cannot be read. Check V$ENCRYPTION_WALLET and that the wallet file / HSM is reachable.',
    bgProcess: `Background process ${o} is not running: look in the alert log and the process trace files; a dead mandatory process usually means the instance is about to terminate. Plan a restart if the instance stays up.`,
    archiverStuck: 'Archiving has failed: check V$ARCHIVE_DEST (ERROR column), the free space in the archive destination / FRA and the alert log; after fixing run ALTER SYSTEM ARCHIVE LOG ALL; Until then the database can hang when all redo logs are full.',
    spaceErrors: `A segment could not extend (${o}): find the tablespace in the alert log line, add a datafile or raise MAXSIZE (ALTER TABLESPACE ... ADD DATAFILE ...) and check the disk / diskgroup space.`,
    standbyRedo: 'Add standby redo logs on the standby (and the primary): ALTER DATABASE ADD STANDBY LOGFILE THREAD n GROUP g SIZE <same as online logs>; one more group per thread than online groups.',
    dgFinish: 'The standby has a lot of received redo still to apply: check V$MANAGED_STANDBY (MRP status), I/O and CPU on the standby and whether apply is running (real-time apply).',
    dbServices: `Start the service: srvctl start service -d <db> -s ${o} (RAC / Restart) or EXEC DBMS_SERVICE.START_SERVICE('${o}'); If it was stopped on purpose, switch this check off.`,
    controlfileMirror: 'Multiplex: add a second control file on another disk (ALTER SYSTEM SET control_files=... SCOPE=SPFILE, copy the file while the database is down) and add a second member to each redo log group (ALTER DATABASE ADD LOGFILE MEMBER ...). On ASM with normal/high redundancy this is less critical.',
    inDoubt: `A distributed transaction is stuck (${o}): see DBA_2PC_PENDING and DBA_2PC_NEIGHBORS; if the remote side is gone, resolve it: COMMIT FORCE '${o}'; or ROLLBACK FORCE '${o}'; then EXEC DBMS_TRANSACTION.PURGE_LOST_DB_ENTRY('${o}');`,
    responseTime: 'The database answers slowly even to a trivial query: check CPU/memory on the server, the listener, network latency and the sessions / wait events.',
    forceLogging: 'Switch it on on the primary: ALTER DATABASE FORCE LOGGING; (otherwise NOLOGGING operations cannot be applied on the standby).',
    blockChangeTracking: 'Enable it (Enterprise Edition): ALTER DATABASE ENABLE BLOCK CHANGE TRACKING USING FILE \'<path>\'; Incremental backups then read only the changed blocks.',
    paramChange: `Parameter ${o} was changed: confirm that the change was planned (alert log has the ALTER SYSTEM statement; V$SPPARAMETER shows the new value).`,
    resmgrThrottle: `Sessions wait on "${o}": the active Resource Manager plan limits them. Check DBA_RSRC_PLAN_DIRECTIVES and the consumer groups, or raise the limit for that group.`,
    osKernel: 'Read the kernel log: dmesg -T | grep -iE "killed process|i/o error". For OOM kills add memory / reduce SGA+PGA or fix the huge-pages setup; for I/O errors check the disk, HBA and storage path immediately.',
    fsReadonly: `Filesystem ${o} went read-only (usually after an I/O error): check dmesg, fix the storage, then fsck / remount read-write. Oracle files on it will fail.`,
    diskPath: `A disk path is down (${o}): check multipath -ll, the HBA / cable / switch and the storage controller; redundancy is lost until the path is back.`,
    osFds: 'The system is close to its file handle limit: raise fs.file-max (sysctl) and the oracle user nofile limit, or find the process that leaks handles (lsof | awk to count per process).',
    osThreads: 'The system or the user is close to its process/thread limit: raise nproc in /etc/security/limits.conf (and kernel.pid_max / threads-max), or find the process that creates too many threads (ps -eLf | awk to count).',
    traceSize: 'Purge old traces: adrci> SET HOMEPATH <home>; PURGE -AGE 10080 -TYPE TRACE; and set a regular purge policy.',
    availability: 'Check the listener and instance on the host (lsnrctl status; sqlplus / as sysdba → startup if it is down) and the alert log.',
    tablespace: `Add space: ALTER TABLESPACE ${o} ADD DATAFILE SIZE 10G AUTOEXTEND ON; or RESIZE an existing datafile. Find the biggest segments: SELECT owner, segment_name, ROUND(bytes/1048576) mb FROM dba_segments WHERE tablespace_name='${o}' ORDER BY bytes DESC FETCH FIRST 10 ROWS ONLY;`,
    growth: `Plan more space for ${o} before it fills; check what grows: DBA_HIST_SEG_STAT (needs Diagnostics Pack) or the segment list above.`,
    temp: 'Find the heavy temp users: SELECT s.sid, s.username, u.blocks*8/1024 mb FROM v$tempseg_usage u JOIN v$session s ON s.saddr=u.session_addr ORDER BY 3 DESC; then add a tempfile or tune the sort/hash SQL.',
    fra: 'Check what fills the recovery area: SELECT * FROM v$recovery_area_usage; run an RMAN backup of archivelogs and DELETE OBSOLETE, or increase DB_RECOVERY_FILE_DEST_SIZE.',
    asm: 'Check free space per disk group (V$ASM_DISKGROUP), remove unneeded files or add disks.',
    sessions: 'Look at who holds the sessions: SELECT username, machine, COUNT(*) FROM v$session GROUP BY username, machine ORDER BY 3 DESC; fix leaking apps or raise the SESSIONS parameter.',
    processes: 'Look at who holds the processes (V$PROCESS / V$SESSION by machine); raise the PROCESSES parameter if the load is legitimate (needs restart).',
    blocking: 'Find the blocker: SELECT inst_id, sid, serial#, username, sql_id, blocking_session FROM gv$session WHERE blocking_session IS NOT NULL; ask the owner to commit/rollback, or kill the blocker only after checking it.',
    backup: 'Check RMAN / the backup scheduler and V$RMAN_BACKUP_JOB_DETAILS for the last status and errors.',
    archBacklog: 'Archiving cannot keep up: check the archive destination space (FRA / disk, V$RECOVERY_FILE_DEST), V$ARCHIVE_DEST_STATUS errors and the ARCn processes; free space or fix the destination first.',
    longTxn: 'Find it: SELECT s.inst_id, s.sid, s.serial#, s.username, s.machine, t.start_date, t.used_ublk FROM gv$transaction t JOIN gv$session s ON s.saddr=t.ses_addr AND s.inst_id=t.inst_id ORDER BY t.start_date; ask the owner to commit/rollback (a forgotten session holds locks and undo).',
    deadlocks: 'Deadlocks are an application problem: see the trace files named in the alert log (ORA-00060) for the two statements and the lock order; fix the order in which the application locks rows.',
    corruption: 'Run: SELECT * FROM v$database_block_corruption; then RMAN> RECOVER CORRUPTION LIST (or BLOCKRECOVER) from a good backup. Contact Oracle Support if unsure - do this promptly.',
    datafile: 'Check V$DATAFILE / V$RECOVER_FILE: if it needs recovery restore and recover the file with RMAN; if it was taken offline on purpose, bring it online (ALTER DATABASE DATAFILE ... ONLINE) when ready.',
    redoMember: 'Check the file on disk (V$LOGFILE): re-create the member (ALTER DATABASE ADD LOGFILE MEMBER ... ; ALTER DATABASE DROP LOGFILE MEMBER ...) so the group has redundancy again.',
    archiveMode: 'Production data should be recoverable to a point in time: plan downtime, then SHUTDOWN IMMEDIATE; STARTUP MOUNT; ALTER DATABASE ARCHIVELOG; ALTER DATABASE OPEN; and set up archive log backups.',
    logSync: 'Commits are slow: check the redo log disk speed (V$LOG, LGWR wait events), the number of commits per second (applications committing in a loop) and the I/O load on the redo log device.',
    pga: 'Find the big PGA users: SELECT s.sid, s.username, p.pga_used_mem/1048576 mb FROM v$process p JOIN v$session s ON s.paddr=p.addr ORDER BY 3 DESC; tune the SQL or raise PGA_AGGREGATE_TARGET / LIMIT.',
    bufferHit: 'Low hit ratio alone does not prove a problem; look at top SQL by physical reads and the SGA/db_cache_size advice (V$DB_CACHE_ADVICE).',
    libraryHit: 'Low library cache hit ratio is usually unshared SQL (literals instead of bind variables) or a too small shared pool; look at V$SQLAREA for many similar statements.',
    hardParse: 'Many hard parses: look for statements with literals instead of bind variables (V$SQLAREA grouped by FORCE_MATCHING_SIGNATURE) and the shared pool size.',
    waitClass: 'Find what the sessions wait for: SELECT event, COUNT(*) FROM v$session WHERE wait_class = \'<class>\' GROUP BY event ORDER BY 2 DESC; then look at the SQL of those sessions (sql_id in V$SESSION).',
    limits: 'The resource is close to its limit: check V$RESOURCE_LIMIT; raise the parameter (needs restart for some) or find what uses it (transactions, locks, parallel servers).',
    cursors: 'One session keeps many cursors open: SELECT sid, COUNT(*) FROM v$open_cursor GROUP BY sid ORDER BY 2 DESC; fix the application to close cursors (or raise OPEN_CURSORS). At 100% users get ORA-01000.',
    suspended: 'The statement waits for space: see DBA_RESUMABLE (ERROR_MSG), add space to the full tablespace / fix the quota; the session continues by itself.',
    dgErrors: 'Read V$DATAGUARD_STATUS (and the alert log) around the time of the message; fix the network, destination or the standby and verify V$ARCHIVE_DEST_STATUS.',
    dgApply: 'Start redo apply on the standby: ALTER DATABASE RECOVER MANAGED STANDBY DATABASE USING CURRENT LOGFILE DISCONNECT; (or via Data Guard broker), and check the alert log of the standby why it stopped.',
    brokenJobs: 'Find the cause in the alert log / DBA_SCHEDULER_JOB_RUN_DETAILS, then re-enable: EXEC DBMS_JOB.BROKEN(job, FALSE) or DBMS_SCHEDULER.ENABLE(\'owner.job\').',
    dataFailure: 'In RMAN run: LIST FAILURE; ADVISE FAILURE; then REPAIR FAILURE PREVIEW and repair (review before running).',
    incident: 'Look at the incident with ADRCI (SHOW INCIDENT; SHOW PROBLEM) and open a support request if it is ORA-00600 / ORA-07445.',
    asmDisk: 'Check V$ASM_DISK / V$ASM_DISKGROUP and the storage: bring the disk back (ALTER DISKGROUP ... ONLINE DISK ...) before the repair timer (disk_repair_time) drops it.',
    pdbStatus: 'Open the pluggable database if it should be in use: ALTER PLUGGABLE DATABASE <name> OPEN; (ignore / turn this check off if it is closed on purpose).',
    failedLogins: 'Many failed logins: find the source in UNIFIED_AUDIT_TRAIL (USERID, USERHOST, OS_USERNAME); it may be a wrong password in an application or an attack.',
    osSwap: 'The server swaps memory to disk, which makes everything slow: find what uses the memory (SGA/PGA too big for the RAM, other programs) and reduce it or add RAM.',
    fsUsed: 'Free space on that filesystem: find big files (du -xh <mount> | sort -rh | head), delete old trace/audit/log/dump files, or extend the filesystem.',
    fsInodes: 'The filesystem has too many small files: find the folder with the most files (for example old trace files: find <mount> -xdev -type f | cut -d/ -f1-5 | sort | uniq -c | sort -rn | head) and clean it up.',
    osMem: 'Memory of the host is almost used: check SGA/PGA sizes against the RAM (free -m, ps aux --sort=-rss | head) and stop or shrink what is not needed.',
    hostCpu: 'The host CPU is busy: top shows the processes; check if it is Oracle (look at the busy sessions) or something else on the server.',
    hostIowait: 'The CPUs wait for the disks: check the storage (iostat -x 5), the busiest files and whether a backup or batch job runs now.',
    hostListener: 'Start the listener as the oracle user: lsnrctl start (check lsnrctl status and the listener log for why it stopped).',
    listenerErrors: 'Read the newest TNS- errors in listener.log: tail -200 <listener.log> | grep TNS-; many TNS-12xxx are connection problems from clients, TNS-12514 means a service is not registered.',
    hostReboot: 'The server restarted a few minutes ago. If it was not planned, find out why (last -x | head, /var/log/messages) and check that the database and listener came up.',
    backupFailed: 'Open the failed job in V$RMAN_BACKUP_JOB_DETAILS and the RMAN log, fix the cause and re-run the backup.',
    dgLag: 'Check the standby: SELECT process, status, sequence# FROM v$managed_standby; verify the redo transport on the primary (V$ARCHIVE_DEST_STATUS) and the network.',
    dgDest: 'Check the error text, the destination disk/network and the standby; then ALTER SYSTEM SET log_archive_dest_state_n=ENABLE for the destination after it is fixed.',
    dgGap: 'Check V$ARCHIVE_GAP on the standby and copy/register the missing archived logs, or let FAL fetch them (check FAL_SERVER).',
    alertlog: `Read the alert log around the time of ${o}; for ORA-00600/07445 collect the incident with ADRCI and open a support request.`,
    redo: 'Many log switches: check for batch/bulk loads and the redo log size (V$LOG); consider larger redo logs.',
    undo: 'Check V$UNDOSTAT and the undo tablespace size / UNDO_RETENTION; add undo space for "no space" errors, enlarge retention for snapshot-too-old.',
    scheduler: `Check why the job failed: SELECT log_date, status, additional_info FROM dba_scheduler_job_run_details WHERE job_name = (SELECT SUBSTR('${o}', INSTR('${o}','.')+1) FROM dual) ORDER BY log_date DESC;`,
    invalid: `Recompile: EXEC UTL_RECOMP.RECOMP_PARALLEL(4, '${o}'); then list what stays invalid: SELECT object_name, object_type FROM dba_objects WHERE owner='${o}' AND status='INVALID';`,
    unusable: `Rebuild the unusable indexes of ${o}: SELECT 'ALTER INDEX '||owner||'.'||index_name||' REBUILD ONLINE;' FROM dba_indexes WHERE owner='${o}' AND status='UNUSABLE';`,
    longrun: 'Look at the session and its SQL (V$SESSION, V$SQL by SQL_ID); decide with the owner whether to wait, tune the SQL, or kill the session.',
    cpu: 'Find the top CPU SQL (V$SQL ordered by CPU_TIME or ASH) and check for runaway sessions or a missing index.',
    io: 'Check I/O wait events (V$SYSTEM_EVENT: db file sequential read) and the storage side for latency.',
    load: 'Average active sessions is high compared with CPUs: check top wait events and top SQL (ASH/AWR).',
    uptime: 'The instance was restarted recently: check the alert log for the reason (crash vs planned) and that applications reconnected.',
    locked: `Account ${o} was locked by too many failed logins: find the source (audit/listener log), fix the application password, then ALTER USER ${o} ACCOUNT UNLOCK;`,
    expiry: `Account ${o} password expires soon (or has expired): reset it in a planned way (ALTER USER ${o} IDENTIFIED BY ...) and update the applications that use it; consider the profile's PASSWORD_LIFE_TIME.`,
  };
  return F[check] || '';
}

function evaluate(raw, cfg, ctx) {
  ctx = ctx || {};
  const c = cfg.checks, findings = [], unknown = new Set(), errors = {}, metrics = [];
  const thr = (check, obj) => { const r = (cfg.objRules || []).find(x => x.check === check && (x.db === '*' || String(x.db) === String(ctx.dbId)) && String(x.object).toLowerCase() === String(obj).toLowerCase()); return r ? { ignore: !!r.ignore, warn: r.warn !== undefined && r.warn !== null ? r.warn : c[check].warn, crit: r.crit !== undefined && r.crit !== null ? r.crit : c[check].crit } : c[check]; };
  const met = (check, object, value) => { if (value !== null && value !== undefined && isFinite(value)) metrics.push({ check, object: String(object || ''), value }); };
  const add = (check, object, severity, title, detail, value) => findings.push({ check, object: object || '', severity, title, detail, value });
  const rowsOf = (k, check) => {
    const r = raw[k];
    if (!r) { unknown.add(check); return null; }
    if (r.error) { unknown.add(check); errors[check] = r.error; return null; }
    return r.map(up);
  };

  // availability / instance state (a failed connection is decided by the caller, see collect())
  if (c.availability.enabled) {
    const rows = rowsOf('inst', 'availability');
    if (rows && rows[0]) {
      const i = rows[0], primary = /PRIMARY/i.test(i.DATABASE_ROLE || '');
      if (primary && String(i.STATUS || '').toUpperCase() !== 'OPEN')
        add('availability', i.INSTANCE_NAME, 'CRITICAL', 'Instance is not OPEN', `Instance ${i.INSTANCE_NAME} status=${i.STATUS}, open mode=${i.OPEN_MODE}`, i.STATUS);
      const upMin = num(i.UP_MIN);
      if (c.uptime.enabled && upMin !== null && upMin < c.uptime.warn)
        add('uptime', i.INSTANCE_NAME, 'WARNING', `Instance ${i.INSTANCE_NAME} restarted ${upMin} min ago`, `Instance ${i.INSTANCE_NAME} has been up for only ${upMin} minutes (alert shown for ${c.uptime.warn} min after a restart)`, upMin);
    }
  }
  const pctCheck = (key, check, label) => {
    if (!c[check].enabled) return;
    const rows = rowsOf(key, check); if (!rows) return;
    for (const r of rows) {
      const th = thr(check, r.OBJ); if (th.ignore) continue;
      const v = num(r.USED_PCT), sev = levelFor(v, th.warn, th.crit); met(check, r.OBJ, v);
      if (sev) add(check, r.OBJ, sev, `${label} ${r.OBJ} is ${v}% full`, `${label} ${r.OBJ}: ${v}% used (warning ≥ ${th.warn}%, critical ≥ ${th.crit}%)`, v);
    }
  };
  pctCheck('ts', 'tablespace', 'Tablespace');
  pctCheck('fra', 'fra', 'Recovery area');
  pctCheck('asm', 'asm', 'ASM disk group');

  if (c.sessions.enabled || c.processes.enabled) {
    const r = raw.res;
    if (!r || r.error) {
      for (const k of ['sessions', 'processes']) { unknown.add(k); if (r && r.error && c[k].enabled) errors[k] = r.error; }
    } else {
      for (const row of r.map(up)) {
        const name = String(row.RESOURCE_NAME || '').toLowerCase(); const check = name === 'sessions' ? 'sessions' : name === 'processes' ? 'processes' : null;
        if (!check || !c[check].enabled) continue;
        const lim = num(row.LIMIT_VALUE), cur = num(row.CUR);
        if (lim === null || lim <= 0 || cur === null) continue;           // UNLIMITED or unreadable → nothing to compare
        const pct = Math.round(cur * 1000 / lim) / 10, sev = levelFor(pct, c[check].warn, c[check].crit); met(check, name, pct);
        if (sev) add(check, name, sev, `${name} at ${pct}% of limit`, `${cur} of ${lim} ${name} in use = ${pct}% (warning ≥ ${c[check].warn}%, critical ≥ ${c[check].crit}%)`, pct);
      }
    }
  }
  if (c.blocking.enabled) {
    const rows = rowsOf('blocked', 'blocking');
    if (rows && rows[0]) {
      const n = num(rows[0].CNT) || 0, w = num(rows[0].MAXWAIT) || 0;
      if (n >= c.blocking.warn) add('blocking', 'sessions', w >= c.blocking.crit ? 'CRITICAL' : 'WARNING', `${n} session(s) blocked for over 60 s`, `${n} session(s) waiting on a blocker; longest wait ${w} s (critical when ≥ ${c.blocking.crit} s)`, n);
    }
  }
  if (c.backup.enabled) {
    const rows = rowsOf('backup', 'backup');
    if (rows && rows[0]) {
      const cnt = num(rows[0].CNT) || 0, h = num(rows[0].HRS);
      if (cnt === 0 || h === null) add('backup', 'rman', 'WARNING', 'No successful database backup found', 'V$RMAN_BACKUP_JOB_DETAILS has no completed DB FULL/DB INCR job', null);
      else { const sev = levelFor(h, c.backup.warn, c.backup.crit); if (sev) add('backup', 'rman', sev, `Last successful backup was ${h} h ago`, `Last successful DB backup finished ${h} hours ago (warning ≥ ${c.backup.warn} h, critical ≥ ${c.backup.crit} h)`, h); }
    }
  }
  if (c.backupFailed.enabled) {
    const rows = rowsOf('bkfail', 'backupFailed');
    if (rows && rows[0] && (num(rows[0].CNT) || 0) > 0) add('backupFailed', 'rman', 'WARNING', `${rows[0].CNT} RMAN job(s) failed in the last 24 h`, 'Check V$RMAN_BACKUP_JOB_DETAILS / RMAN logs', num(rows[0].CNT));
  }
  // ── additional OEM-style checks ──────────────────────────────────────────────────────────────
  if (c.temp.enabled) pctCheck('temp', 'temp', 'Temporary tablespace');
  if (c.growth.enabled && !(raw.ts && !raw.ts.error)) { unknown.add('growth'); if (raw.ts && raw.ts.error) errors.growth = raw.ts.error; }
  if (c.growth.enabled && raw.ts && !raw.ts.error && ctx.samples) {
    for (const r of raw.ts.map(up)) {
      const th = thr('growth', r.OBJ); if (th.ignore) continue;
      const d = forecastDays(ctx.samples(r.OBJ), ctx.now || Date.now()), sev = d === null ? null : levelLow(d, th.warn, th.crit);
      if (sev) add('growth', r.OBJ, sev, `Tablespace ${r.OBJ} will be full in about ${d} days`, `At the current growth trend (last 72 h) tablespace ${r.OBJ} reaches 100% in about ${d} days (warning ≤ ${th.warn} d, critical ≤ ${th.crit} d)`, d);
    }
  }
  if (c.dgLag.enabled) {
    const rows = rowsOf('dgstats', 'dgLag');
    if (rows) for (const r of rows) {
      const sec = lagSeconds(r.VALUE), sev = sec === null ? null : levelFor(sec, c.dgLag.warn, c.dgLag.crit);
      if (sev) add('dgLag', r.NAME, sev, `Data Guard ${r.NAME} is ${sec} s`, `${r.NAME} = ${r.VALUE} (${sec} s; warning ≥ ${c.dgLag.warn} s, critical ≥ ${c.dgLag.crit} s)`, sec);
    }
  }
  if (c.dgDest.enabled) {
    const rows = rowsOf('dgdest', 'dgDest');
    if (rows) for (const r of rows) add('dgDest', 'dest' + r.DEST_ID, 'CRITICAL', `Archive destination ${r.DEST_ID} is in ERROR`, `Destination ${r.DEST_ID}: ${r.ERROR || 'no error text'}`, null);
  }
  if (c.dgGap.enabled) {
    const rows = rowsOf('dggap', 'dgGap');
    if (rows && rows[0] && (num(rows[0].CNT) || 0) > 0) add('dgGap', 'gap', 'CRITICAL', `Archive gap on the standby (${rows[0].CNT} range(s))`, 'V$ARCHIVE_GAP reports missing archived logs on this standby', num(rows[0].CNT));
  }
  if (c.alertlog.enabled) {
    const rows = rowsOf('alertlog', 'alertlog');
    const CRIT = new Set(['ORA-00600', 'ORA-07445', 'ORA-01578', 'ORA-00603', 'ORA-00494', 'ORA-00257']);
    if (rows) for (const r of rows) if (r.CODE) add('alertlog', r.CODE, CRIT.has(r.CODE) ? 'CRITICAL' : 'WARNING', `${r.CODE} in the alert log (${r.CNT}x, last ${r.LAST_AT})`, `${r.CODE} appeared ${r.CNT} time(s) in the last 60 minutes; last at ${r.LAST_AT}. The alert clears 60 minutes after the last occurrence.`, num(r.CNT));
  }
  if (c.redo.enabled) {
    const rows = rowsOf('redo', 'redo');
    if (rows && rows[0]) { const n = num(rows[0].CNT), sev = levelFor(n, c.redo.warn, c.redo.crit); if (sev) add('redo', 'switches', sev, `${n} redo log switches in the last hour`, `${n} log switches in 60 min (warning ≥ ${c.redo.warn}, critical ≥ ${c.redo.crit})`, n); }
  }
  if (c.undo.enabled) {
    const rows = rowsOf('undo', 'undo');
    if (rows && rows[0]) {
      const ns = num(rows[0].NOSPACE) || 0, so = num(rows[0].SNAPOLD) || 0;
      if (ns > 0) add('undo', 'nospace', 'CRITICAL', `Undo "no space" errors in the last hour (${ns})`, `V$UNDOSTAT reports ${ns} out-of-space error(s) in the last hour`, ns);
      if (so >= c.undo.warn) add('undo', 'snapshot', 'WARNING', `ORA-01555 snapshot too old: ${so} in the last hour`, `${so} snapshot-too-old error(s) in 60 min (warning ≥ ${c.undo.warn})`, so);
    }
  }
  const countCheck = (key, check, titleFn, detailFn) => {
    if (!c[check].enabled) return;
    const rows = rowsOf(key, check); if (!rows) return;
    for (const r of rows) { const n = num(r.CNT), sev = levelFor(n, c[check].warn, c[check].crit); if (sev) add(check, r.OBJ, sev, titleFn(r, n), detailFn(r, n, c[check]), n); }
  };
  countCheck('sched', 'scheduler', (r, n) => `Scheduler job ${r.OBJ} failed ${n}x in the last hour`, (r, n, k) => `${n} failed run(s) of ${r.OBJ} in 60 min (warning ≥ ${k.warn}, critical ≥ ${k.crit})`);
  countCheck('invalid', 'invalid', (r, n) => `${n} invalid objects in schema ${r.OBJ}`, (r, n, k) => `Schema ${r.OBJ} has ${n} invalid objects (warning ≥ ${k.warn}, critical ≥ ${k.crit})`);
  countCheck('unusable', 'unusable', (r, n) => `${n} unusable indexes in schema ${r.OBJ}`, (r, n, k) => `Schema ${r.OBJ} has ${n} UNUSABLE indexes (warning ≥ ${k.warn}, critical ≥ ${k.crit})`);
  if (c.longrun.enabled) {
    const rows = rowsOf('longrun', 'longrun');
    if (rows) for (const r of rows) {
      const m = num(r.MINS), sev = levelFor(m, c.longrun.warn, c.longrun.crit);
      if (sev) add('longrun', `${r.INST_ID}-${r.SID}-${r.SERIAL}`, sev, `Session ${r.SID},${r.SERIAL} (${r.USERNAME}) active for ${m} min`, `Instance ${r.INST_ID} session ${r.SID},${r.SERIAL} user ${r.USERNAME} sql_id ${r.SQL_ID || '-'} has been ACTIVE for ${m} minutes (warning ≥ ${c.longrun.warn}, critical ≥ ${c.longrun.crit})`, m);
    }
  }
  if (c.cpu.enabled || c.io.enabled || c.load.enabled) {
    const r = raw.sysm;
    if (!r || r.error) { for (const k of ['cpu', 'io', 'load']) { unknown.add(k); if (r && r.error && c[k].enabled) errors[k] = r.error; } }
    else {
      const m = {}; for (const x of r.map(up)) m[x.N] = num(x.V);
      // DATABASE CPU = CPU time used by Oracle only (all its sessions + background processes): 'CPU Usage Per Sec' is in centiseconds per second,
      // so cores busy = value / 100, and % of the server's CPUs = value / number of CPUs. The CPU of other programs on the server is NOT in it (see hostCpu = whole server).
      const cores = m.num_cpus > 0 ? m.num_cpus : (m.cpu_count > 0 ? m.cpu_count : 0);
      if (c.cpu.enabled && m['CPU Usage Per Sec'] != null && cores > 0) { const v = Math.min(100, Math.round(m['CPU Usage Per Sec'] / cores * 10) / 10), sev = levelFor(v, c.cpu.warn, c.cpu.crit); met('cpu', 'database', v); if (sev) add('cpu', 'database', sev, `Database CPU at ${v}%`, `Oracle itself uses ${v}% of the server's ${cores} CPU(s) (60 s average; warning ≥ ${c.cpu.warn}%, critical ≥ ${c.cpu.crit}%). Other programs are not counted here`, v); }
      if (c.io.enabled && m['Average Synchronous Single-Block Read Latency'] != null) { const v = Math.round(m['Average Synchronous Single-Block Read Latency'] * 10) / 10, sev = levelFor(v, c.io.warn, c.io.crit); met('io', 'single-block', v); if (sev) add('io', 'single-block', sev, `Single-block read latency ${v} ms`, `Average synchronous single-block read latency ${v} ms (warning ≥ ${c.io.warn} ms, critical ≥ ${c.io.crit} ms)`, v); }
      if (c.load.enabled && m['Average Active Sessions'] != null && m.cpu_count > 0) { const v = Math.round(m['Average Active Sessions'] / m.cpu_count * 100) / 100, sev = levelFor(v, c.load.warn, c.load.crit); met('load', 'aas', v); if (sev) add('load', 'aas', sev, `Active sessions are ${v}x the CPU count`, `Average active sessions ${m['Average Active Sessions']} on ${m.cpu_count} CPU(s) = ${v}x (warning ≥ ${c.load.warn}, critical ≥ ${c.load.crit})`, v); }
    }
  }
  if (c.locked.enabled) {
    const rows = rowsOf('locked', 'locked');
    if (rows) for (const r of rows) add('locked', r.OBJ, 'WARNING', `Account ${r.OBJ} is locked (failed-login limit)`, `Account ${r.OBJ} is LOCKED(TIMED) since ${r.LOCKED_AT}: too many failed logins`, null);
  }
  if (c.expiry.enabled) {
    const rows = rowsOf('expiry', 'expiry');
    if (rows) for (const r of rows) {
      const d = num(r.DAYS_LEFT), expired = r.ST === 'EXPIRED' || (d !== null && d < 0);
      const sev = expired ? 'CRITICAL' : levelLow(d, c.expiry.warn, c.expiry.crit);
      if (sev) add('expiry', r.OBJ, sev, expired ? `Password of ${r.OBJ} has expired` : `Password of ${r.OBJ} expires in ${d} days`, `Account ${r.OBJ} status ${r.ST}, ${d} day(s) until the password expires (warning ≤ ${c.expiry.warn} d, critical ≤ ${c.expiry.crit} d)`, d);
    }
  }
  for (const f of findings) f.fix = fixFor(f.check, f.object);
  // more production checks
  if (c.archiveMode.enabled) {
    const rows = rowsOf('inst', 'archiveMode');
    if (rows && rows[0] && /PRIMARY/i.test(rows[0].DATABASE_ROLE || '') && String(rows[0].LOG_MODE || '').toUpperCase() === 'NOARCHIVELOG')
      add('archiveMode', rows[0].INSTANCE_NAME, 'WARNING', 'Database runs in NOARCHIVELOG mode', 'Redo is not archived, so the database can only be restored to its last full backup - no point-in-time recovery. Production databases normally run in ARCHIVELOG mode (turn this check off for a database that is meant to be like this).', 'NOARCHIVELOG');
  }
  if (c.archBacklog.enabled) {
    const rows = rowsOf('archlog', 'archBacklog');
    if (rows) for (const r of rows) {
      const v = num(r.USED_PCT); if (v === null) continue; const o = 'thread ' + r.OBJ, sev = levelFor(v, c.archBacklog.warn, c.archBacklog.crit); met('archBacklog', o, v);
      if (sev) add('archBacklog', o, sev, `Archiving is behind on redo ${o} (${v}% of the log groups wait)`, `Redo ${o}: ${v}% of the log groups that are not current are still waiting to be archived (warning ≥ ${c.archBacklog.warn}%, critical ≥ ${c.archBacklog.crit}%). At 100% the database stops accepting changes until archiving catches up.`, v);
    }
  }
  if (c.longTxn.enabled) {
    const rows = rowsOf('ltxn', 'longTxn');
    if (rows && rows[0]) {
      const v = num(rows[0].MAXMIN), n = num(rows[0].CNT), sev = v === null ? null : levelFor(v, c.longTxn.warn, c.longTxn.crit); if (v !== null) met('longTxn', 'oldest transaction', v);
      if (sev) add('longTxn', 'oldest transaction', sev, `A transaction has been open for ${v} minutes`, `The oldest open (uncommitted) transaction is ${v} minutes old; ${n} transaction(s) are open in total (warning ≥ ${c.longTxn.warn} min, critical ≥ ${c.longTxn.crit} min). Long transactions hold locks and undo space.`, v);
    }
  }
  if (c.deadlocks.enabled) {
    if (raw.dlk && raw.dlk.error) { unknown.add('deadlocks'); errors.deadlocks = raw.dlk.error; }
    else if (raw.dlkHr === undefined || raw.dlkHr === null) unknown.add('deadlocks');
    else { const v = raw.dlkHr, sev = levelFor(v, c.deadlocks.warn, c.deadlocks.crit); met('deadlocks', 'database', v);
      if (sev) add('deadlocks', 'database', sev, `${v} deadlock(s) in the last hour`, `${v} deadlock(s) (ORA-00060) happened in the last hour (warning ≥ ${c.deadlocks.warn}, critical ≥ ${c.deadlocks.crit}). Counted by the agent from V$SYSSTAT 'enqueue deadlocks'.`, v); }
  }
  if (c.corruption.enabled) {
    const rows = rowsOf('corrupt', 'corruption'), n = rows && rows[0] ? num(rows[0].CNT) : null;
    if (n > 0) add('corruption', 'database', 'CRITICAL', `Block corruption detected (${n} block${n === 1 ? '' : 's'})`, `V$DATABASE_BLOCK_CORRUPTION lists ${n} corrupt block(s). Data in them cannot be read correctly until they are repaired.`, n);
  }
  if (c.datafile.enabled) {
    const rows = rowsOf('dfile', 'datafile');
    if (rows) for (const r of rows) { const st = String(r.ST || '').toUpperCase(), bad = st === 'RECOVER' || st === 'SYSOFF'; add('datafile', r.OBJ, bad ? 'CRITICAL' : 'WARNING', `Datafile is ${st}`, `Datafile ${r.OBJ} has status ${st}${bad ? ' - it needs recovery or the database cannot use it' : ' - taken offline (fine if done on purpose)'}`, st); }
  }
  if (c.redoMember.enabled) {
    const rows = rowsOf('rmember', 'redoMember');
    if (rows) for (const r of rows) add('redoMember', r.OBJ, 'WARNING', `Redo log member is INVALID (group ${r.GRP})`, `Redo log member ${r.OBJ} of group ${r.GRP} has status INVALID: the group lost a copy of its redo (less protection against disk loss).`, 'INVALID');
  }
  if (c.logSync.enabled) {
    const rows = rowsOf('logsync', 'logSync'), v = rows && rows[0] ? num(rows[0].MS) : null;
    if (v !== null) { const sev = levelFor(v, c.logSync.warn, c.logSync.crit); met('logSync', 'log file sync', v);
      if (sev) add('logSync', 'log file sync', sev, `Commit wait (log file sync) is ${v} ms`, `Average 'log file sync' wait ${v} ms over the last minute (warning ≥ ${c.logSync.warn} ms, critical ≥ ${c.logSync.crit} ms). Slow commits make applications slow.`, v); }
  }
  if (c.pga.enabled) {
    const rows = rowsOf('pga', 'pga'), v = rows && rows[0] ? num(rows[0].USED_PCT) : null;
    if (v !== null) { const sev = levelFor(v, c.pga.warn, c.pga.crit); met('pga', 'PGA', v);
      if (sev) add('pga', 'PGA', sev, `PGA memory is ${v}% of its limit`, `Total PGA allocated is ${v}% of PGA_AGGREGATE_LIMIT (warning ≥ ${c.pga.warn}%, critical ≥ ${c.pga.crit}%). At the limit Oracle terminates sessions (ORA-04036).`, v); }
  }
  if (c.bufferHit.enabled || c.libraryHit.enabled || c.hardParse.enabled) {
    const r = raw.sysm;
    if (!r || r.error) { for (const k of ['bufferHit', 'libraryHit', 'hardParse']) { unknown.add(k); if (r && r.error && c[k].enabled) errors[k] = r.error; } }
    else {
      const m = {}; for (const x of r.map(up)) m[x.N] = num(x.V);
      const hit = (k, metric, label) => { if (!c[k].enabled || m[metric] == null) return; const v = Math.round(m[metric] * 10) / 10, sev = levelLow(v, c[k].warn, c[k].crit); met(k, label, v); if (sev) add(k, label, sev, `${label} is ${v}%`, `${label} ${v}% (warning ≤ ${c[k].warn}%, critical ≤ ${c[k].crit}%)`, v); };
      hit('bufferHit', 'Buffer Cache Hit Ratio', 'Buffer cache hit ratio'); hit('libraryHit', 'Library Cache Hit Ratio', 'Library cache hit ratio');
      if (c.hardParse.enabled && m['Hard Parse Count Per Sec'] != null) { const v = Math.round(m['Hard Parse Count Per Sec'] * 10) / 10, sev = levelFor(v, c.hardParse.warn, c.hardParse.crit); met('hardParse', 'hard parses', v); if (sev) add('hardParse', 'hard parses', sev, `${v} hard parses per second`, `Hard parses per second: ${v} (warning ≥ ${c.hardParse.warn}, critical ≥ ${c.hardParse.crit}).`, v); }
    }
  }
  // checks of the OEM metric reference that need no extra license
  if (c.waitClass.enabled) {
    const rows = rowsOf('wclass', 'waitClass');
    if (rows) for (const r of rows) { const v = num(r.AAS); if (v === null) continue; const sev = levelFor(v, c.waitClass.warn, c.waitClass.crit); met('waitClass', r.OBJ, v);
      if (sev) add('waitClass', r.OBJ, sev, `${v} sessions are waiting on "${r.OBJ}"`, `On average ${v} session(s) waited on wait class "${r.OBJ}" during the last minute (warning ≥ ${c.waitClass.warn}, critical ≥ ${c.waitClass.crit}).`, v); }
  }
  if (c.limits.enabled && raw.res && !raw.res.error) {
    for (const row of raw.res.map(up)) {
      const name = String(row.RESOURCE_NAME || '').toLowerCase(); if (name === 'sessions' || name === 'processes') continue;
      const lim = num(row.LIMIT_VALUE), cur = num(row.CUR); if (lim === null || lim <= 0 || cur === null) continue;
      const pct = Math.round(cur * 1000 / lim) / 10, sev = levelFor(pct, c.limits.warn, c.limits.crit); met('limits', name, pct);
      if (sev) add('limits', name, sev, `Resource ${name} is at ${pct}% of its limit`, `Resource ${name}: ${cur} of ${lim} used = ${pct}% (warning ≥ ${c.limits.warn}%, critical ≥ ${c.limits.crit}%).`, pct);
    }
  } else if (c.limits.enabled) { unknown.add('limits'); if (raw.res && raw.res.error) errors.limits = raw.res.error; }
  if (c.cursors.enabled) {
    const rows = rowsOf('cursors', 'cursors'), cur = rows && rows[0] ? num(rows[0].CUR) : null, lim = rows && rows[0] ? num(rows[0].LIM) : null;
    if (cur !== null && lim && lim > 0) { const pct = Math.round(cur * 1000 / lim) / 10, sev = levelFor(pct, c.cursors.warn, c.cursors.crit); met('cursors', 'busiest session', pct);
      if (sev) add('cursors', 'busiest session', sev, `A session has ${cur} open cursors (${pct}% of the limit)`, `The busiest session has ${cur} open cursors; OPEN_CURSORS is ${lim} (${pct}%; warning ≥ ${c.cursors.warn}%, critical ≥ ${c.cursors.crit}%). At 100% that session gets ORA-01000.`, pct); }
  }
  if (c.suspended.enabled) {
    const rows = rowsOf('suspended', 'suspended');
    if (rows) for (const r of rows) add('suspended', 'session ' + r.OBJ, 'CRITICAL', `Session ${r.OBJ} is suspended (out of space)`, `Session ${r.OBJ} waits because a space problem stopped its statement: ${String(r.MSG || '').split('\n')[0]}`, r.OBJ);
  }
  if (c.dgErrors.enabled) {
    const rows = rowsOf('dgerr', 'dgErrors'), n = rows && rows[0] ? num(rows[0].CNT) : null;
    if (n > 0) add('dgErrors', 'dataguard', 'WARNING', `${n} Data Guard error message${n === 1 ? '' : 's'} in the last hour`, `V$DATAGUARD_STATUS shows ${n} Error/Fatal message(s) in the last hour. Latest: ${String(rows[0].MSG || '').slice(0, 200)}`, n);
  }
  if (c.dgApply.enabled) {
    const inst = rowsOf('inst', 'dgApply'), rows = rowsOf('dgapply', 'dgApply');
    if (inst && inst[0] && rows && /PHYSICAL STANDBY/i.test(inst[0].DATABASE_ROLE || '') && num(rows[0] && rows[0].CNT) === 0)
      add('dgApply', inst[0].INSTANCE_NAME, 'CRITICAL', 'Standby is not applying redo (MRP is not running)', 'This physical standby has no managed recovery (MRP) process, so it falls further behind the primary.', 0);
  }
  if (c.brokenJobs.enabled) {
    const rows = rowsOf('bjobs', 'brokenJobs');
    if (rows) for (const r of rows) add('brokenJobs', r.OBJ, 'WARNING', `${r.OBJ} is BROKEN`, `${r.OBJ} is marked broken and will not run until it is fixed and enabled again.`, 'BROKEN');
  }
  if (c.dataFailure.enabled) {
    const rows = rowsOf('dfail', 'dataFailure'), n = rows && rows[0] ? num(rows[0].CNT) : null, cr = rows && rows[0] ? num(rows[0].CRIT) : 0;
    if (n > 0) add('dataFailure', 'database', cr > 0 ? 'CRITICAL' : 'WARNING', `${n} open data failure${n === 1 ? '' : 's'} (Data Recovery Advisor)`, `V$IR_FAILURE lists ${n} open failure(s)${cr > 0 ? ', ' + cr + ' of them CRITICAL' : ''}.`, n);
  }
  if (c.incident.enabled) {
    const rows = rowsOf('incid', 'incident'), n = rows && rows[0] ? num(rows[0].CNT) : null;
    if (n > 0) add('incident', 'adr', 'WARNING', `${n} new diagnostic incident${n === 1 ? '' : 's'} in the last hour`, `The database raised ${n} ADR incident(s) in the last hour (for example ORA-00600 / ORA-07445 / a process crash).`, n);
  }
  if (c.asmDisk.enabled) {
    const rows = rowsOf('asmdisk', 'asmDisk');
    if (rows) for (const r of rows) add('asmDisk', r.OBJ, 'CRITICAL', `ASM disk ${r.OBJ} is ${r.ST}`, `ASM disk ${r.OBJ} has mode/state ${r.ST}: redundancy is reduced or the disk is lost.`, r.ST);
  }
  if (c.pdbStatus.enabled) {
    const rows = rowsOf('pdb', 'pdbStatus');
    if (rows) for (const r of rows) if (String(r.ST || '').toUpperCase() === 'MOUNTED') add('pdbStatus', r.OBJ, 'WARNING', `Pluggable database ${r.OBJ} is MOUNTED (closed)`, `Pluggable database ${r.OBJ} is not open, so its users cannot connect.`, 'MOUNTED');
  }
  if (c.failedLogins.enabled) {
    const rows = rowsOf('flogin', 'failedLogins'), n = rows && rows[0] ? num(rows[0].CNT) : null;
    if (n !== null) { const sev = levelFor(n, c.failedLogins.warn, c.failedLogins.crit); met('failedLogins', 'database', n);
      if (sev) add('failedLogins', 'database', sev, `${n} failed logins in the last hour`, `${n} failed logon attempts in the last hour (warning ≥ ${c.failedLogins.warn}, critical ≥ ${c.failedLogins.crit}). Could be a wrong password in an application or an attack.`, n); }
  }
  if (c.failedLoginSource.enabled) {
    const rows = rowsOf('flsrc', 'failedLoginSource');
    if (rows) for (const r of rows) { const n = num(r.CNT); if (n === null) continue; met('failedLoginSource', r.OBJ, n); const sev = levelFor(n, c.failedLoginSource.warn, c.failedLoginSource.crit);
      if (sev) add('failedLoginSource', String(r.OBJ), sev, `${n} failed logins from ${r.OBJ} in the last hour`, `${n} failed logon attempts from client machine ${r.OBJ} (last user ${r.USR || '?'}, program ${r.PRG || '?'}) in the last hour (warning ≥ ${c.failedLoginSource.warn}, critical ≥ ${c.failedLoginSource.crit}). A wrong password in one application, or an attack from that machine.`, n); }
  }
  if (c.osSwap.enabled) {
    const rows = rowsOf('osswap', 'osSwap'), v = rows && rows[0] ? num(rows[0].USED_PCT) : null;
    if (v !== null) { const sev = levelFor(v, c.osSwap.warn, c.osSwap.crit); met('osSwap', 'swap', v);
      if (sev) add('osSwap', 'swap', sev, `Swap space is ${v}% used`, `The server uses ${v}% of its swap space (warning ≥ ${c.osSwap.warn}%, critical ≥ ${c.osSwap.crit}%). Heavy swapping makes the database very slow.`, v); }
  }
  // ════ more OEM-style checks (second extension) ═══════════════════════════════════════════
  const NOW = ctx.now || Date.now(), mem = ctx.mem || {}, touch = () => { if (ctx.touch) ctx.touch(); };
  if (c.undoUsage.enabled) {
    const rows = rowsOf('undots', 'undoUsage');
    if (rows) for (const r of rows) {
      const v = num(r.USED_PCT); if (v === null) continue; met('undoUsage', r.OBJ, v); const sev = levelFor(v, c.undoUsage.warn, c.undoUsage.crit);
      if (sev) add('undoUsage', r.OBJ, sev, `Undo tablespace ${r.OBJ} is ${v}% full`, `Undo tablespace ${r.OBJ}: ${v}% used (warning ≥ ${c.undoUsage.warn}%, critical ≥ ${c.undoUsage.crit}%). When undo cannot grow, big transactions fail (ORA-30036) and queries get ORA-01555.`, v);
    }
  }
  if (c.tsFree.enabled) {
    const rows = rowsOf('ts', 'tsFree');
    if (rows) for (const r of rows) {
      const g = num(r.FREE_GB), p = num(r.USED_PCT); if (g === null) continue; met('tsFree', r.OBJ, g);
      const sev = (p !== null && p >= 80) ? levelLow(g, c.tsFree.warn, c.tsFree.crit) : null;      // a big empty tablespace is never a problem: only look at the ones that are at least 80% full
      if (sev) add('tsFree', r.OBJ, sev, `Tablespace ${r.OBJ} has only ${g} GB free`, `Tablespace ${r.OBJ} has ${g} GB free (including the autoextend room) and is ${p}% full (warning ≤ ${c.tsFree.warn} GB, critical ≤ ${c.tsFree.crit} GB).`, g);
    }
  }
  if (c.archRate.enabled) {
    const rows = rowsOf('archrate', 'archRate'), v = rows && rows[0] ? num(rows[0].GB) : null;
    if (v !== null) { met('archRate', 'archive logs', v); const sev = levelFor(v, c.archRate.warn, c.archRate.crit);
      if (sev) add('archRate', 'archive logs', sev, `Archive logs grew by ${v} GB in the last hour`, `${v} GB of redo was archived in the last 60 minutes (${rows[0].CNT} logs; warning ≥ ${c.archRate.warn} GB, critical ≥ ${c.archRate.crit} GB). A sudden jump means a bulk load, a runaway job or a loop; the archive destination / FRA can fill quickly.`, v); }
  }
  if (c.statsStale.enabled || c.statsMissing.enabled) {
    for (const [k, col, what] of [['statsStale', 'STALE', 'stale'], ['statsMissing', 'MISSING', 'missing']]) {
      if (!c[k].enabled) continue; const rows = rowsOf('stats', k); if (!rows) continue;
      for (const r of rows) { const n = num(r[col]); if (n === null) continue; const sev = levelFor(n, c[k].warn, c[k].crit); met(k, r.OBJ, n);
        if (sev) add(k, r.OBJ, sev, `${n} table${n === 1 ? '' : 's'} with ${what} optimizer statistics in schema ${r.OBJ}`, `Schema ${r.OBJ}: ${n} table(s) with ${what} statistics (warning ≥ ${c[k].warn}, critical ≥ ${c[k].crit}). Bad statistics make the optimizer choose slow plans.`, n); }
    }
  }
  if (c.statsJob.enabled) {
    const rows = rowsOf('sjob', 'statsJob');
    if (rows) for (const r of rows) {
      const n = num(r.CNT) || 0;
      if (r.K === 'FAILED' && n > 0) add('statsJob', 'stats job', 'WARNING', `Automatic statistics job failed ${n}x in the last 24 h`, `The automatic optimizer statistics collection job failed ${n} time(s) in the last 24 hours${r.MSG ? ': ' + String(r.MSG).slice(0, 200) : ''}`, n);
      if (r.K === 'DISABLED' && n > 0) add('statsJob', 'disabled', 'WARNING', 'Automatic optimizer statistics collection is disabled', 'The auto optimizer stats collection task is not enabled, so statistics are no longer refreshed by Oracle.', n);
    }
  }
  if (c.listenerReach.enabled) {
    const t = raw.tcp;
    if (!t) unknown.add('listenerReach');
    else if (!t.ok) add('listenerReach', t.host + ':' + t.port, 'CRITICAL', `Listener ${t.host}:${t.port} does not answer`, `The dashboard server could not open a connection to ${t.host}:${t.port} within 4 seconds. New connections to this database fail; sessions that are already connected keep working.`, null);
    else { met('listenerReach', t.host + ':' + t.port, t.ms); const sev = levelFor(t.ms, c.listenerReach.warn, c.listenerReach.crit);
      if (sev) add('listenerReach', t.host + ':' + t.port, sev, `Listener ${t.host}:${t.port} answers slowly (${t.ms} ms)`, `Opening a connection to the listener took ${t.ms} ms (warning ≥ ${c.listenerReach.warn} ms, critical ≥ ${c.listenerReach.crit} ms).`, t.ms); }
  }
  if (c.roleChange.enabled) {
    const rows = rowsOf('inst', 'roleChange');
    if (rows && rows[0]) {
      const i = rows[0], role = String(i.DATABASE_ROLE || '').toUpperCase(), mode = String(i.OPEN_MODE || '').toUpperCase().replace(/^READ ONLY.*/, 'READ ONLY'), rm = mem.role || (mem.role = {});
      const opened = /^READ/.test(mode), wasOpened = /^READ/.test(rm.mode || '');
      if (rm.role && (rm.role !== role || (opened && wasOpened && rm.mode !== mode))) { rm.from = rm.role + ' / ' + rm.mode; rm.at = NOW; touch(); }        // a role change, or read write <-> read only (a normal restart that passes MOUNTED is ignored)
      if (rm.role !== role || (opened && rm.mode !== mode) || (!rm.mode && mode)) { rm.role = role; if (opened || !rm.mode) rm.mode = mode; touch(); }
      if (rm.at && NOW - rm.at < c.roleChange.warn * 60000) add('roleChange', i.INSTANCE_NAME, 'CRITICAL', `Database role / open mode changed: ${rm.from} → ${role} / ${mode}`, `${i.INSTANCE_NAME} was ${rm.from} and is now ${role} / ${mode} (a switchover, failover or someone changed the open mode). Shown for ${c.roleChange.warn} minutes.`, role);
      if (role === 'PRIMARY' && /READ ONLY/.test(mode)) add('roleChange', 'openmode', 'CRITICAL', 'Primary database is open READ ONLY', `The primary database ${i.INSTANCE_NAME} is open ${mode}: applications cannot write.`, mode);
    }
  }
  if (c.flashbackUse.enabled) {
    const rows = rowsOf('fbuse', 'flashbackUse');
    if (rows) for (const r of rows) { const v = num(r.USED_PCT); if (v === null) continue; met('flashbackUse', 'flashback logs', v); const sev = levelFor(v, c.flashbackUse.warn, c.flashbackUse.crit);
      if (sev) add('flashbackUse', 'flashback logs', sev, `Flashback logs use ${v}% of the recovery area`, `Flashback logs take ${v}% of the fast recovery area (warning ≥ ${c.flashbackUse.warn}%, critical ≥ ${c.flashbackUse.crit}%). When the area is full flashback logging and archiving stop.`, v); }
  }
  if (c.restorePoint.enabled) {
    const rows = rowsOf('rpoint', 'restorePoint');
    if (rows) for (const r of rows) { const d = num(r.DAYS); if (d === null) continue; const sev = levelFor(d, c.restorePoint.warn, c.restorePoint.crit);
      if (sev) add('restorePoint', r.OBJ, sev, `Guaranteed restore point ${r.OBJ} is ${d} days old`, `Guaranteed restore point ${r.OBJ} (${r.GB} GB of flashback logs) was created ${d} days ago (warning ≥ ${c.restorePoint.warn} d, critical ≥ ${c.restorePoint.crit} d). It keeps every changed block in the recovery area until it is dropped.`, d); }
  }
  if (raw.tpsRate !== undefined && raw.tpsRate !== null) met('tpsRate', 'Transactions per second', raw.tpsRate);     // graph only (no alert); the alert check 'tps' is separate and unchanged
  if (c.aas.enabled || c.tps.enabled || c.parseFail.enabled || c.sharedPool.enabled) {
    const r = raw.sysm, ks = ['aas', 'tps', 'parseFail', 'sharedPool'];
    if (!r || r.error) { for (const k of ks) { unknown.add(k); if (r && r.error && c[k].enabled) errors[k] = r.error; } }
    else {
      const m = {}; for (const x of r.map(up)) m[x.N] = num(x.V);
      const one = (k, metric, label, unit, low) => {
        if (!c[k].enabled) return; if (m[metric] == null) { unknown.add(k); return; }
        const v = Math.round(m[metric] * 100) / 100, sev = low ? levelLow(v, c[k].warn, c[k].crit) : levelFor(v, c[k].warn, c[k].crit); met(k, label, v);
        if (sev) add(k, label, sev, `${label} is ${v}${unit}`, `${label}: ${v}${unit} over the last minute (warning ${low ? '≤' : '≥'} ${c[k].warn}${unit}, critical ${low ? '≤' : '≥'} ${c[k].crit}${unit}).`, v);
      };
      one('aas', 'Average Active Sessions', 'Average active sessions (DB time)', '', false);
      one('tps', 'User Transaction Per Sec', 'Transactions per second', '', false);
      one('parseFail', 'Parse Failure Count Per Sec', 'Parse failures per second', '', false);
      one('sharedPool', 'Shared Pool Free %', 'Shared pool free', '%', true);
    }
  }
  if (c.redoSpace.enabled) {
    if (raw.rsr && raw.rsr.error) { unknown.add('redoSpace'); errors.redoSpace = raw.rsr.error; }
    else if (raw.rsrHr === undefined || raw.rsrHr === null) unknown.add('redoSpace');
    else { const v = raw.rsrHr, sev = levelFor(v, c.redoSpace.warn, c.redoSpace.crit); met('redoSpace', 'database', v);
      if (sev) add('redoSpace', 'database', sev, `${v} redo log space requests in the last hour`, `Sessions had to wait for space in the redo log ${v} time(s) in the last hour (warning ≥ ${c.redoSpace.warn}, critical ≥ ${c.redoSpace.crit}). The log buffer or the log files are too small / too slow. Counted by the agent from V$SYSSTAT 'redo log space requests'.`, v); }
  }
  if (c.dbGrowth.enabled) {
    if (!raw.dbsize || raw.dbsize.error) { unknown.add('dbGrowth'); if (raw.dbsize && raw.dbsize.error) errors.dbGrowth = raw.dbsize.error; }
    else if (ctx.samples) { const g = slopePerDay(ctx.samples('__dbsize'), NOW);
      if (g !== null) { met('dbGrowth', 'database size', g); const sev = levelFor(g, c.dbGrowth.warn, c.dbGrowth.crit);
        if (sev) add('dbGrowth', 'database size', sev, `The database grows by about ${g} GB per day`, `Total datafile size grew about ${g} GB per day over the last 3 days (warning ≥ ${c.dbGrowth.warn} GB/day, critical ≥ ${c.dbGrowth.crit} GB/day). Check that storage can follow.`, g); } }
  }
  for (const [k, filt] of [['topEvent', n => !/^enq:/i.test(n) && !/^resmgr:/i.test(n)], ['enqueueWait', n => /^enq:/i.test(n) && !(c.blocking && c.blocking.enabled && /row lock contention/i.test(n))]]) {
    if (!c[k].enabled) continue; const rows = rowsOf('evt', k); if (!rows) continue;
    for (const r of rows) { const v = num(r.AAS); if (v === null || !filt(String(r.OBJ))) continue; const sev = levelFor(v, c[k].warn, c[k].crit); met(k, r.OBJ, v);
      if (sev) add(k, r.OBJ, sev, `${v} sessions wait on "${r.OBJ}"`, `On average ${v} session(s) waited on "${r.OBJ}" in the last minute (warning ≥ ${c[k].warn}, critical ≥ ${c[k].crit}).`, v); }
  }
  for (const [k, nm] of [['dgTransportLag', 'transport lag'], ['dgApplyLag', 'apply lag']]) {
    if (!c[k].enabled) continue; const rows = rowsOf('dgstats', k); if (!rows) continue;
    for (const r of rows) if (String(r.NAME).toLowerCase() === nm) { const sec = lagSeconds(r.VALUE), sev = sec === null ? null : levelFor(sec, c[k].warn, c[k].crit); if (sec !== null) met(k, nm, sec);
      if (sev) add(k, nm, sev, `Data Guard ${nm} is ${sec} s`, `${nm} = ${r.VALUE} (${sec} s; warning ≥ ${c[k].warn} s, critical ≥ ${c[k].crit} s)`, sec); }
  }
  if (c.dgBroker.enabled) {
    const rows = rowsOf('dgbroker', 'dgBroker');
    if (rows) for (const r of rows) {
      const bad = [], no = v => /^(FALSE|NO|N)$/i.test(String(v == null ? '' : v).trim());
      if (r.ENABLED !== undefined && no(r.ENABLED)) bad.push('disabled'); if (r.METADATA_VALID !== undefined && no(r.METADATA_VALID)) bad.push('configuration metadata not valid');
      if (r.STATUS !== undefined && num(r.STATUS) !== null && num(r.STATUS) !== 0) bad.push('status ORA-' + String(num(r.STATUS)).padStart(5, '0'));
      if (bad.length) add('dgBroker', String(r.DATABASE || r.CONFIG_NAME || 'broker'), 'WARNING', `Data Guard broker: ${r.DATABASE || r.CONFIG_NAME || 'configuration'} ${bad.join(', ')}`, `V$DG_BROKER_CONFIG reports ${bad.join(', ')} for ${r.DATABASE || r.CONFIG_NAME}. Run SHOW CONFIGURATION in DGMGRL for the details.`, bad[0]);
    }
  }
  if (c.fsfo.enabled) {
    const rows = rowsOf('fsfo', 'fsfo');
    if (rows && rows[0]) {
      const st = String(rows[0].ST || '').toUpperCase(), obs = String(rows[0].OBS || '').toUpperCase();
      if (st && st !== 'DISABLED') {
        if (st === 'REINSTATE REQUIRED') add('fsfo', 'status', 'CRITICAL', 'Fast-Start Failover: the old primary must be reinstated', `FS_FAILOVER_STATUS = ${st}.`, st);
        else if (['TARGET OVER LAG LIMIT', 'UNSYNCHRONIZED', 'LAGGING', 'STALLED', 'SUSPENDED'].includes(st)) add('fsfo', 'status', 'WARNING', `Fast-Start Failover is not ready: ${st}`, `FS_FAILOVER_STATUS = ${st}: an automatic failover would not happen or would lose data right now.`, st);
        if (obs === 'NO') add('fsfo', 'observer', 'WARNING', 'Fast-Start Failover observer is not connected', 'FSFO is enabled but no observer is connected, so an automatic failover cannot start.', 'NO');
      }
    }
  }
  if (c.racNode.enabled) {
    const inst = raw.inst && !raw.inst.error ? raw.inst.map(up)[0] : null, rows = rowsOf('racnode', 'racNode');
    if (rows && inst && /PRIMARY/i.test(inst.DATABASE_ROLE || '')) for (const r of rows) add('racNode', 'thread ' + r.OBJ, 'CRITICAL', `RAC instance of redo thread ${r.OBJ}${r.INST ? ' (' + r.INST + ')' : ''} is not running`, `Redo thread ${r.OBJ} is enabled but no instance runs it: that node is down, evicted or was stopped.`, r.OBJ);
  }
  if (c.racLatency.enabled || c.racLost.enabled) {
    const g = raw.gcd;
    if (raw.gcstat && raw.gcstat.error) { for (const k of ['racLatency', 'racLost']) { unknown.add(k); if (c[k].enabled) errors[k] = raw.gcstat.error; } }
    else if (!g) { if (c.racLatency.enabled) unknown.add('racLatency'); if (c.racLost.enabled) unknown.add('racLost'); }
    else {
      if (c.racLatency.enabled) { const v = g.ms; if (v === null || v === undefined) unknown.add('racLatency'); else { met('racLatency', 'interconnect', v); const sev = levelFor(v, c.racLatency.warn, c.racLatency.crit);
        if (sev) add('racLatency', 'interconnect', sev, `Interconnect block receive time is ${v} ms`, `Average gc block receive time over the last minutes is ${v} ms (warning ≥ ${c.racLatency.warn} ms, critical ≥ ${c.racLatency.crit} ms). The cluster interconnect is slow or busy.`, v); } }
      if (c.racLost.enabled) { const v = g.lostHr; if (v === null || v === undefined) unknown.add('racLost'); else { met('racLost', 'interconnect', v); const sev = levelFor(v, c.racLost.warn, c.racLost.crit);
        if (sev) add('racLost', 'interconnect', sev, `${v} blocks lost on the interconnect in the last hour`, `The cluster lost ${v} global cache block(s) in the last hour (warning ≥ ${c.racLost.warn}, critical ≥ ${c.racLost.crit}). Check the private network (packet loss, MTU, jumbo frames).`, v); } }
    }
  }
  if (c.racEviction.enabled) {
    const rows = rowsOf('racevict', 'racEviction'), n = rows && rows[0] ? num(rows[0].CNT) : null;
    if (n > 0) add('racEviction', 'cluster', 'CRITICAL', `RAC node eviction in the last hour (${n} message${n === 1 ? '' : 's'})`, `The alert log shows an instance/node eviction (ORA-29740 / ORA-29770) in the last hour. Latest: ${String(rows[0].MSG || '').slice(0, 200)}`, n);
  }
  if (c.defaultPwd.enabled) {
    const rows = rowsOf('defpwd', 'defaultPwd');
    if (rows) for (const r of rows) add('defaultPwd', r.OBJ, 'WARNING', `Account ${r.OBJ} is open and still has its default password`, `Account ${r.OBJ} is OPEN and its password is a well-known default (DBA_USERS_WITH_DEFPWD). Anyone can log in.`, 'DEFAULT');
  }
  if (c.sysdbaLogin.enabled) {
    const rows = rowsOf('uaudsysdba', 'sysdbaLogin'), n = rows && rows[0] ? num(rows[0].CNT) : null;
    if (n !== null) { met('sysdbaLogin', 'database', n); const sev = levelFor(n, c.sysdbaLogin.warn, c.sysdbaLogin.crit);
      if (sev) add('sysdbaLogin', 'database', sev, `${n} SYSDBA login${n === 1 ? '' : 's'} in the last hour`, `${n} successful SYSDBA logon(s) in the last hour (warning ≥ ${c.sysdbaLogin.warn}, critical ≥ ${c.sysdbaLogin.crit}). Check that these were planned administrator sessions.`, n); }
  }
  if (c.privGrant.enabled) {
    const rows = rowsOf('privs', 'privGrant');
    if (rows) {
      const cur = rows.map(r => String(r.OBJ)), pg = mem.priv || (mem.priv = { known: null, seen: {} });
      if (pg.known === null) { pg.known = cur.slice(); touch(); }                                  // the first reading is the baseline: nothing is reported
      else {
        const gone = pg.known.filter(k => !cur.includes(k)); if (gone.length) { pg.known = pg.known.filter(k => cur.includes(k)); touch(); }
        for (const k of Object.keys(pg.seen)) if (!cur.includes(k)) { delete pg.seen[k]; touch(); }
        for (const k of cur) if (!pg.known.includes(k)) {
          if (!pg.seen[k]) { pg.seen[k] = NOW; touch(); }
          if (NOW - pg.seen[k] < c.privGrant.warn * 3600000) add('privGrant', k, 'WARNING', `New powerful privilege: ${k}`, `${k} was not there before (granted since the agent last looked). Shown for ${c.privGrant.warn} hours, then it becomes part of the normal state. Confirm that it was approved.`, k);
          else { pg.known.push(k); delete pg.seen[k]; touch(); }
        }
      }
    }
  }
  if (c.auditSize.enabled) {
    const rows = rowsOf('audsize', 'auditSize'), v = rows && rows[0] ? num(rows[0].GB) : null;
    if (v !== null) { met('auditSize', 'audit trail', v); const sev = levelFor(v, c.auditSize.warn, c.auditSize.crit);
      if (sev) add('auditSize', 'audit trail', sev, `The audit trail is ${v} GB`, `The audit tables (AUD$ / FGA_LOG$ / AUDSYS) take ${v} GB (warning ≥ ${c.auditSize.warn} GB, critical ≥ ${c.auditSize.crit} GB). Purge old records (DBMS_AUDIT_MGMT) before they fill SYSTEM / SYSAUX.`, v); }
  }
  if (c.backupDuration.enabled || c.backupSize.enabled) {
    for (const [k, what] of [['backupDuration', 'duration'], ['backupSize', 'size']]) {
      if (!c[k].enabled) continue; const rows = rowsOf('bkdur', k); if (!rows) continue;
      for (const r of rows) {
        const n = num(r.N) || 0; if (n < 4) continue;                                       // need the last backup and at least 3 earlier ones to compare with
        const last = num(k === 'backupDuration' ? r.LAST_SEC : r.LAST_BYTES), avg = num(k === 'backupDuration' ? r.AVG_SEC : r.AVG_BYTES); if (last === null || !(avg > 0)) continue;
        if (k === 'backupDuration' && last < 300) continue;
        const ratio = Math.round(last / avg * 100) / 100, sev = k === 'backupDuration' ? levelFor(ratio, c[k].warn, c[k].crit) : levelLow(ratio, c[k].warn, c[k].crit); met(k, r.OBJ, ratio);
        if (sev) add(k, r.OBJ, sev, `${r.OBJ} backup ${what} is ${ratio}x the usual`, `The last ${r.OBJ} backup ${k === 'backupDuration' ? 'took ' + Math.round(last / 60) + ' min, usual ' + Math.round(avg / 60) + ' min' : 'wrote ' + Math.round(last / 1048576) + ' MB, usual ' + Math.round(avg / 1048576) + ' MB'} (ratio ${ratio}; warning ${k === 'backupDuration' ? '≥' : '≤'} ${c[k].warn}, critical ${k === 'backupDuration' ? '≥' : '≤'} ${c[k].crit}).`, ratio);
      }
    }
  }
  if (c.archNotBacked.enabled) {
    const rows = rowsOf('archnb', 'archNotBacked'), h = rows && rows[0] ? num(rows[0].OLDEST_H) : null, n = rows && rows[0] ? num(rows[0].CNT) : 0;
    if (h !== null && n > 0) { met('archNotBacked', 'archive logs', h); const sev = levelFor(h, c.archNotBacked.warn, c.archNotBacked.crit);
      if (sev) add('archNotBacked', 'archive logs', sev, `${n} archived logs have no backup (oldest ${h} h)`, `${n} archived redo log(s) were never backed up; the oldest was created ${h} hours ago (warning ≥ ${c.archNotBacked.warn} h, critical ≥ ${c.archNotBacked.crit} h). If the disk is lost, the work since the last backup is lost.`, h); }
  }
  if (c.cfAutobackup.enabled) {
    const rows = rowsOf('cfauto', 'cfAutobackup');
    if (rows && rows[0] && String(rows[0].V || '').toUpperCase() !== 'ON') add('cfAutobackup', 'rman', 'WARNING', 'RMAN control file autobackup is OFF', 'CONFIGURE CONTROLFILE AUTOBACKUP is not ON: after a backup the control file and spfile are not saved, which makes a restore of the whole database much harder.', 'OFF');
  }
  if (c.registry.enabled) {
    const rows = rowsOf('registry', 'registry');
    if (rows) for (const r of rows) add('registry', r.OBJ, 'WARNING', `Database component ${r.OBJ} is ${r.ST}`, `DBA_REGISTRY shows component ${r.OBJ} with status ${r.ST} (not VALID), usually after a failed upgrade or patch. Run utlrp.sql / datapatch and check the log.`, r.ST);
  }
  if (c.sqlpatch.enabled) {
    const rows = rowsOf('sqlpatch', 'sqlpatch');
    if (rows) for (const r of rows) add('sqlpatch', 'patch ' + r.OBJ, 'WARNING', `SQL patch ${r.OBJ} did not finish OK (${r.ST})`, `DBA_REGISTRY_SQLPATCH shows patch ${r.OBJ} with status ${r.ST} in the last 90 days and no later success. Run datapatch -verbose and read its log.`, r.ST);
  }
  if (c.traceSize.enabled) {
    const rows = rowsOf('trace', 'traceSize'), v = rows && rows[0] ? num(rows[0].GB) : null;
    if (v !== null) { met('traceSize', 'trace files', v); const sev = levelFor(v, c.traceSize.warn, c.traceSize.crit);
      if (sev) add('traceSize', 'trace files', sev, `Trace files take ${v} GB`, `V$DIAG_TRACE_FILE lists ${rows[0].CNT} trace files with ${v} GB in total (warning ≥ ${c.traceSize.warn} GB, critical ≥ ${c.traceSize.crit} GB). Clean old traces with adrci PURGE or set a purge policy.`, v); }
  }
  {
    const inst0 = raw.inst && !raw.inst.error ? raw.inst.map(up)[0] : null, role0 = inst0 ? String(inst0.DATABASE_ROLE || '') : '', primary0 = /PRIMARY/i.test(role0), standby0 = /STANDBY/i.test(role0);
    if (c.tdeWallet.enabled) {
      const rows = rowsOf('tdewallet', 'tdeWallet');
      if (rows) for (const r of rows) {
        const st = String(r.STATUS || '').toUpperCase(), enc = num(r.ENC) || 0;
        if (enc > 0 && /^(CLOSED|NOT_AVAILABLE|OPEN_NO_MASTER_KEY|UNDEFINED)$/.test(st)) add('tdeWallet', 'instance ' + r.INST_ID, 'CRITICAL', `TDE wallet is ${st} (instance ${r.INST_ID})`, `V$ENCRYPTION_WALLET shows status ${st} (${r.WALLET_TYPE || 'wallet type unknown'}) while the database has encrypted tablespaces or columns. Encrypted data cannot be read or written.`, st);
      }
    }
    if (c.bgProcess.enabled) {
      const rows = rowsOf('bgproc', 'bgProcess');
      if (rows) for (const r of rows) if (num(r.RUN) === 0) add('bgProcess', `${r.NAME} (instance ${r.INST_ID})`, 'CRITICAL', `Background process ${r.NAME} is not running (instance ${r.INST_ID})`, `V$BGPROCESS shows no process for ${r.NAME}. A mandatory background process that is gone normally takes the instance down.`, r.NAME);
    }
    if (c.archiverStuck.enabled) {
      const rows = rowsOf('archiver', 'archiverStuck');
      if (rows) for (const r of rows) {
        const st = String(r.ARCHIVER || '').toUpperCase(), arch = inst0 && String(inst0.LOG_MODE || '').toUpperCase() === 'ARCHIVELOG';
        if (st === 'FAILED') add('archiverStuck', 'instance ' + r.INST_ID, 'CRITICAL', `The archiver has FAILED (instance ${r.INST_ID})`, 'V$INSTANCE.ARCHIVER = FAILED: redo logs cannot be archived. When all online logs are full the database stops accepting changes.', st);
        else if (st === 'STOPPED' && primary0 && arch) add('archiverStuck', 'instance ' + r.INST_ID, 'CRITICAL', `The archiver is STOPPED although the database is in ARCHIVELOG mode (instance ${r.INST_ID})`, 'V$INSTANCE.ARCHIVER = STOPPED on a primary in ARCHIVELOG mode: filled redo logs are not archived.', st);
      }
    }
    if (c.spaceErrors.enabled) {
      const rows = rowsOf('spaceerr', 'spaceErrors');
      if (rows) {
        const by = {};
        for (const r of rows) { const code = String(r.CODE || '').replace(/^ORA-0+/, 'ORA-'); if (!/^ORA-\d+$/.test(code)) continue; const b = by[code] || (by[code] = { n: 0, at: '', msg: '' }); b.n += num(r.CNT) || 0; if (String(r.LAST_AT || '') >= b.at) { b.at = String(r.LAST_AT || ''); b.msg = String(r.MSG || ''); } }
        for (const [code, b] of Object.entries(by)) { const sev = levelFor(b.n, c.spaceErrors.warn, c.spaceErrors.crit);
          if (sev) add('spaceErrors', code, sev, `${code}: a segment could not extend (${b.n}x in the last hour)`, `Alert log, last at ${b.at}: ${b.msg.slice(0, 250)}. The application got an error because the tablespace (or temp / undo space) had no room.`, b.n); }
      }
    }
    if (c.standbyRedo.enabled) {
      const rows = rowsOf('standbylog', 'standbyRedo'), r = rows && rows[0];
      if (r && (standby0 || (num(r.DESTS) || 0) > 0)) {
        const srl = num(r.SRL) || 0, orl = num(r.ORL) || 0, thr = Math.max(1, num(r.THR) || 1), need = orl + thr;
        if (srl === 0) add('standbyRedo', 'standby redo logs', 'WARNING', 'No standby redo logs are configured', 'V$STANDBY_LOG is empty: real-time redo transport / apply and fast switchover are not possible (the standby waits for archived logs).', 0);
        else if (srl < need) add('standbyRedo', 'standby redo logs', 'WARNING', `Only ${srl} standby redo log groups (Oracle recommends ${need})`, `${srl} standby redo log group(s) for ${thr} thread(s) with ${orl} online log group(s). Oracle recommends one more standby group per thread than online groups (${need}).`, srl);
        else if (num(r.SRL_BYTES) !== null && num(r.ORL_BYTES) !== null && num(r.SRL_BYTES) < num(r.ORL_BYTES)) add('standbyRedo', 'standby redo logs', 'WARNING', 'Standby redo logs are smaller than the online redo logs', `Smallest standby log ${Math.round(num(r.SRL_BYTES) / 1048576)} MB, largest online log ${Math.round(num(r.ORL_BYTES) / 1048576)} MB. They must be at least as big.`, srl);
      }
    }
    if (c.dgFinish.enabled) {
      const rows = rowsOf('dgfinish', 'dgFinish');
      if (rows) for (const r of rows) { const sec = lagSeconds(r.VALUE); if (sec === null) continue; met('dgFinish', 'apply finish time', sec); const sev = levelFor(sec, c.dgFinish.warn, c.dgFinish.crit);
        if (sev) add('dgFinish', 'apply finish time', sev, `Standby needs about ${Math.round(sec / 60)} min to apply the redo it has received`, `apply finish time = ${r.VALUE} (${sec} s; warning ≥ ${c.dgFinish.warn} s, critical ≥ ${c.dgFinish.crit} s). The apply cannot keep up with the redo that arrives.`, sec); }
    }
    if (c.dbServices.enabled) {
      const rows = rowsOf('dbservices', 'dbServices');
      if (rows && primary0 && /READ WRITE/i.test(String(inst0.OPEN_MODE || ''))) for (const r of rows) add('dbServices', r.OBJ, 'WARNING', `Database service ${r.OBJ} is not running`, `Service ${r.OBJ} is defined (DBA_SERVICES) but is not active on any instance (GV$ACTIVE_SERVICES). Applications that connect through it cannot log in.`, 'STOPPED');
    }
    if (c.controlfileMirror.enabled) {
      const rows = rowsOf('controlfile', 'controlfileMirror'), r = rows && rows[0];
      if (r) {
        const cf = num(r.CF), rl1 = num(r.RL1) || 0;
        if (cf !== null && cf < 2) add('controlfileMirror', 'control file', 'WARNING', 'The database has only one control file', 'V$CONTROLFILE lists one file. Losing it means a recovery; Oracle recommends at least two copies on different disks (on ASM with redundancy this is less critical).', cf);
        if (rl1 > 0) add('controlfileMirror', 'redo logs', 'WARNING', `${rl1} redo log group(s) have only one member`, 'Redo log groups with a single member lose committed work if that file is lost; add a second member on another disk (on ASM with redundancy this is less critical).', rl1);
      }
    }
    if (c.inDoubt.enabled) {
      const rows = rowsOf('indoubt', 'inDoubt');
      if (rows) for (const r of rows) { const h = num(r.HRS); if (h === null) continue; met('inDoubt', r.OBJ, h); const sev = levelFor(h, c.inDoubt.warn, c.inDoubt.crit);
        if (sev) add('inDoubt', String(r.OBJ), sev, `In-doubt distributed transaction ${r.OBJ} is ${h} h old`, `DBA_2PC_PENDING shows transaction ${r.OBJ} in PREPARED state for ${h} hours (warning ≥ ${c.inDoubt.warn} h, critical ≥ ${c.inDoubt.crit} h). It can keep row locks and blocks undo.`, h); }
    }
    if (c.responseTime.enabled) {
      const ms = raw.instMs;
      if (ms === undefined || ms === null) unknown.add('responseTime');
      else { met('responseTime', 'database', ms); const sev = levelFor(ms, c.responseTime.warn, c.responseTime.crit);
        if (sev) add('responseTime', 'database', sev, `The database needs ${ms} ms for a trivial query`, `The agent's instance-state query (on its pooled connection, including getting the connection) took ${ms} ms (warning ≥ ${c.responseTime.warn} ms, critical ≥ ${c.responseTime.crit} ms). This is not a full login test.`, ms); }
    }
    if (c.forceLogging.enabled) {
      const rows = rowsOf('forcelog', 'forceLogging'), r = rows && rows[0];
      if (r && !standby0 && String(r.FL || '').toUpperCase() === 'NO' && (num(r.STB) || 0) > 0) add('forceLogging', 'database', 'WARNING', 'FORCE LOGGING is off although a standby is configured', 'V$DATABASE.FORCE_LOGGING = NO and V$ARCHIVE_DEST has an active standby destination: NOLOGGING operations on the primary leave unrecoverable blocks on the standby.', 'NO');
    }
    if (c.blockChangeTracking.enabled) {
      const rows = rowsOf('bct', 'blockChangeTracking'), r = rows && rows[0];
      if (r && String(r.STATUS || '').toUpperCase() === 'DISABLED' && (num(r.INCR) || 0) > 0) add('blockChangeTracking', 'database', 'WARNING', 'Block change tracking is off although incremental backups run', `${r.INCR} incremental backup job(s) in the last 30 days read every block of the datafiles because block change tracking is disabled. (It is an Enterprise Edition feature: switch this check off on Standard Edition.)`, 'DISABLED');
    }
    if (c.paramChange.enabled) {
      const rows = rowsOf('spparam', 'paramChange');
      if (rows) {
        const sp = rows.find(r => r.OBJ === '#SPFILE');
        if (!sp || !sp.V) { unknown.add('paramChange'); errors.paramChange = 'The instance was not started with an spfile, so parameter changes cannot be tracked.'; }
        else {
          const cur = {}; for (const r of rows) if (r.OBJ !== '#SPFILE') cur[String(r.OBJ)] = String(r.V === null || r.V === undefined ? '' : r.V);
          const pm = mem.param || (mem.param = { base: null, chg: {} });
          if (pm.base === null) { pm.base = cur; touch(); }                                          // the first reading is the baseline: nothing is reported
          else {
            for (const k of Object.keys(cur)) if (!(k in pm.base) || pm.base[k] !== cur[k]) { const old = pm.chg[k] ? pm.chg[k].from : (k in pm.base ? pm.base[k] : null); pm.chg[k] = { at: (pm.chg[k] && pm.chg[k].at) || NOW, from: old, to: cur[k] }; pm.base[k] = cur[k]; touch(); }
            for (const k of Object.keys(pm.base)) if (!(k in cur)) { pm.chg[k] = { at: NOW, from: pm.base[k], to: null }; delete pm.base[k]; touch(); }
            let n = 0;
            for (const [k, ch] of Object.entries(pm.chg)) {
              if (NOW - ch.at >= c.paramChange.warn * 3600000) { delete pm.chg[k]; touch(); continue; }
              if (ch.from === ch.to) continue;
              if (n++ < 30) add('paramChange', k, 'WARNING', `Parameter ${k} was ${ch.to === null ? 'reset' : ch.from === null ? 'set' : 'changed'}`, `${k}: ${ch.from === null ? '(not set)' : ch.from} → ${ch.to === null ? '(not set)' : ch.to}. Shown for ${c.paramChange.warn} hours, then it becomes part of the normal state. Only changes saved in the spfile are seen.`, ch.to === null ? 'reset' : ch.to);
            }
          }
        }
      }
    }
    if (c.resmgrThrottle.enabled) {
      const rows = rowsOf('evt', 'resmgrThrottle');
      if (rows) for (const r of rows) { if (!/^resmgr:/i.test(String(r.OBJ))) continue; const v = num(r.AAS); if (v === null) continue; met('resmgrThrottle', r.OBJ, v); const sev = levelFor(v, c.resmgrThrottle.warn, c.resmgrThrottle.crit);
        if (sev) add('resmgrThrottle', r.OBJ, sev, `${v} sessions are throttled by Resource Manager ("${r.OBJ}")`, `On average ${v} session(s) waited on "${r.OBJ}" in the last minute: the active resource plan limits their CPU / I/O (warning ≥ ${c.resmgrThrottle.warn}, critical ≥ ${c.resmgrThrottle.crit}).`, v); }
    }
  }
  // own checks
  for (const cc of cfg.custom || []) {
    if (!cc.enabled || (cc.dbs && cc.dbs.length && !cc.dbs.includes('*') && !cc.dbs.map(String).includes(String(ctx.dbId)))) continue;
    const id = 'custom:' + cc.id, r = raw.custom && raw.custom[cc.id];
    if (!r) { unknown.add(id); continue; }
    if (r.error) { unknown.add(id); errors[id] = r.error; continue; }
    const low = cc.dir === 'low', u = cc.unit ? ' ' + cc.unit : '';
    for (const row of r.slice(0, 50)) {
      const v = custValue(row); if (v === null) continue;
      const o = up(row).OBJ !== undefined && up(row).OBJ !== null ? String(up(row).OBJ) : '', sev = low ? levelLow(v, cc.warn, cc.crit) : levelFor(v, cc.warn, cc.crit);
      met(id, o, v);
      if (sev) add(id, o, sev, `${cc.name}${o ? ': ' + o : ''} = ${v}${u}`, `${cc.name}${o ? ' (' + o + ')' : ''}: ${v}${u} (warning ${low ? '≤' : '≥'} ${cc.warn}${u}, critical ${low ? '≤' : '≥'} ${cc.crit}${u})`, v);
    }
  }
  return { findings, unknown, errors, metrics };
}

// Alert lifecycle. state = { alerts:{id:alert}, pending:{key:n}, outbox:[...] }. Returns the notification events produced.
function applyFindings(state, db, result, cfg, now) {
  const events = [], key = f => `${db.id}|${f.check}|${f.object}`;
  const seen = new Set();
  const active = Object.values(state.alerts).filter(a => a.dbId === db.id && a.status !== 'CLEARED');

  const uniq = new Map(); for (const f of result.findings) { const k0 = key(f), o = uniq.get(k0); if (!o || sevRank(f.severity) > sevRank(o.severity)) uniq.set(k0, f); }       // one alert per key (an own check that returns several rows without an object name)
  for (const f of uniq.values()) {
    const k = key(f); seen.add(k);
    const cur = active.find(a => a.key === k);
    if (cur) {
      cur.lastSeen = now; cur.detail = f.detail; cur.title = f.title; cur.value = f.value; cur.okStreak = 0; cur.count = (cur.count || 1) + 1;
      if (sevRank(f.severity) > sevRank(cur.severity)) {                       // escalation: re-open, notify again
        cur.severity = f.severity; cur.status = 'OPEN'; cur.ackBy = null; cur.ackAt = null;
        hist(cur, 'ESCALATED', 'agent', 'Got worse: now ' + f.severity + '. ' + f.detail, now); events.push({ type: 'ESCALATED', alertId: cur.id, at: now });
      } else if (sevRank(f.severity) < sevRank(cur.severity)) { cur.severity = f.severity; hist(cur, 'IMPROVED', 'agent', 'Improved: now ' + f.severity + '. ' + f.detail, now); }   // improved: quiet downgrade
      else if (cur.status === 'OPEN' && cur.severity === 'CRITICAL' && cfg.repeatCriticalMin > 0 && cur.notifiedAt && now - cur.notifiedAt >= cfg.repeatCriticalMin * 60000)
        events.push({ type: 'REMINDER', alertId: cur.id, at: now });
    } else {
      state.pending[k] = (state.pending[k] || 0) + 1;
      if (state.pending[k] >= (ONE_SHOT.has(f.check) ? 1 : cfg.confirmations)) {
        delete state.pending[k];
        const a = { id: crypto.randomBytes(6).toString('hex'), key: k, dbId: db.id, dbName: db.name, check: f.check, object: f.object, severity: f.severity,
          title: f.title, detail: f.detail, value: f.value, fix: f.fix || '', status: 'OPEN', openedAt: now, firstSeen: now, lastSeen: now, okStreak: 0, count: 1, ackBy: null, ackAt: null, clearedAt: null, notifiedAt: null };
        state.alerts[a.id] = a; hist(a, 'OPENED', 'agent', f.detail, now);
        events.push({ type: 'OPENED', alertId: a.id, at: now });
      }
    }
  }
  // anything that was NOT seen: pending resets; active alerts clear only if the check really ran and came back healthy
  for (const k of Object.keys(state.pending)) if (k.startsWith(db.id + '|') && !seen.has(k) && !result.unknown.has(k.split('|')[1])) delete state.pending[k];
  for (const a of active) {
    if (seen.has(a.key) || result.unknown.has(a.check)) continue;
    a.okStreak = (a.okStreak || 0) + 1;
    if (a.okStreak >= (ONE_SHOT.has(a.check) ? 1 : cfg.clearAfter)) { a.status = 'CLEARED'; a.clearedAt = now; hist(a, 'CLEARED', 'agent', 'Back to normal', now); events.push({ type: 'CLEARED', alertId: a.id, at: now }); }
  }
  return events;
}

// CRITICAL alerts that stay OPEN (nobody acknowledged) longer than escalation.afterMin are sent ONCE to the escalation addresses
function escalate(state, cfg, now, skipDb) {
  const ev = [], esc = cfg.escalation || {};
  if (!(esc.afterMin > 0) || !String(esc.emails || '').trim()) return ev;
  for (const a of Object.values(state.alerts)) {
    if (a.status !== 'OPEN' || a.severity !== 'CRITICAL' || a.escalatedAt || (skipDb && skipDb(a.dbId))) continue;
    if (now - a.openedAt >= esc.afterMin * 60000) { a.escalatedAt = now; ev.push({ type: 'ESCALATION', alertId: a.id, at: now, to: esc.emails }); }
  }
  return ev;
}

// ════════════ runtime: persistence, collection, notification, routes ══════════════════════════

// ── OS metrics of the database host: ONE read-only shell script per host (fixed text, nothing from the browser except a validated log path) ──
const IS_WIN = process.platform === 'win32';
const LOGRE = IS_WIN ? /^[A-Za-z]:[\\/][\w .\\/()-]{1,300}$/ : /^[\w./-]{1,300}$/;           // listener.log path: no quotes, no shell characters
// the same read-only readings for a Windows server (agent running ON that server, 'Local' mode): PowerShell, output in the same ##sections as the Linux script
function hostScriptWin(h, off) {
  const log = h && h.listenerLog && LOGRE.test(h.listenerLog) ? h.listenerLog : '', o = off === undefined || off === null ? '99999999999999' : String(Math.max(0, Math.floor(Number(off) || 0)));
  return [
    "$ErrorActionPreference='SilentlyContinue'",
    "'##OS'; 'windows'",
    "'##DF'",
    "Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | ForEach-Object { if ($_.Size -gt 0) { $u=$_.Size-$_.FreeSpace; '{0} {1} {2} {3} {4}% {0}' -f $_.DeviceID,[int64]($_.Size/1024),[int64]($u/1024),[int64]($_.FreeSpace/1024),[int][math]::Ceiling(100*$u/$_.Size) } }",
    "'##DFI'",
    "'##MEM'",
    "$o=Get-CimInstance Win32_OperatingSystem; $a=(Get-CimInstance Win32_PerfFormattedData_PerfOS_Memory).AvailableBytes; if (-not $a) { $a=[int64]($o.FreePhysicalMemory*1024) }; 'Mem: {0} {1} {2} 0 0 {3}' -f [int64]($o.TotalVisibleMemorySize*1024),[int64]($o.TotalVisibleMemorySize*1024-$a),[int64]$a,[int64]$a",
    "'##VM'",
    "$l=(Get-CimInstance Win32_Processor | Measure-Object -Property LoadPercentage -Average).Average; if ($l -eq $null) { $l=0 }; $i=100-[int][math]::Round($l); '0 0 0 0 0 0 0 0 0 0 0 0 0 0 {0} 0 0' -f $i",
    "'##LA'",
    "$q=(Get-CimInstance Win32_PerfFormattedData_PerfOS_System).ProcessorQueueLength; if ($q -eq $null) { $q=0 }; '{0} {0} {0} 1/1 1' -f $q; [Environment]::ProcessorCount",
    "'##UP'",
    "[int]((Get-Date)-$o.LastBootUpTime).TotalSeconds",
    "'##LSN'",
    "@(Get-Process tnslsnr).Count",
    log ? `'##LOG'; $f='${log}'; if (Test-Path -LiteralPath $f) { $n=(Get-Item -LiteralPath $f).Length; 'SIZE:'+$n; if ($n -ge ${o}) { $fs=[IO.File]::Open($f,'Open','Read','ReadWrite'); $null=$fs.Seek(${o},'Begin'); $sr=New-Object IO.StreamReader($fs); $t=$sr.ReadToEnd(); $sr.Close(); ($t -split "\\r?\\n") | Select-String 'TNS-[0-9]{5}' | Select-Object -Last 50 | ForEach-Object { $_.Line } } }` : '',
    "'##END'"].join('\n');
}
function hostScript(h, off, win) {
  if (win) return hostScriptWin(h, off);
  const oh = h && h.oraHome && /^\/[\w./-]{1,300}$/.test(h.oraHome) && !/\.\./.test(h.oraHome) ? h.oraHome.replace(/\/+$/, '') : '';
  const log = h && h.listenerLog && /^[\w./-]+$/.test(h.listenerLog) ? h.listenerLog : '', o = off === undefined || off === null ? '99999999999999' : String(Math.max(0, Math.floor(Number(off) || 0)));
  const X = '-x tmpfs -x devtmpfs -x squashfs -x overlay -x iso9660';
  return ['export LC_ALL=C',
    `echo '##DF'; df -P ${X} 2>/dev/null`, `echo '##DFI'; df -Pi ${X} 2>/dev/null`, "echo '##MEM'; free -b 2>/dev/null", "echo '##DSA'; cat /proc/diskstats 2>/dev/null", "echo '##NET'; cat /proc/net/dev 2>/dev/null", "echo '##VM'; vmstat 5 2 2>/dev/null | tail -1", "echo '##DSB'; cat /proc/diskstats 2>/dev/null",
    "echo '##LA'; cat /proc/loadavg 2>/dev/null; nproc 2>/dev/null", "echo '##NTP'; chronyc tracking 2>/dev/null | grep 'System time'; ntpq -c rv 2>/dev/null | tr ',' '\\n' | grep -E '^ *offset'",
    oh ? `echo '##CRS'; if [ -x ${oh}/bin/crsctl ]; then echo OK; timeout 20 ${oh}/bin/crsctl check cluster -all 2>&1 | head -40; else echo MISSING; fi` : '',
    oh ? `echo '##VOTE'; if [ -x ${oh}/bin/crsctl ]; then echo OK; timeout 20 ${oh}/bin/crsctl query css votedisk 2>&1 | head -20; else echo MISSING; fi` : '',
    oh ? `echo '##OCR'; if [ -x ${oh}/bin/ocrconfig ]; then echo OK; echo NOW:$(date '+%Y/%m/%d %H:%M:%S'); timeout 20 ${oh}/bin/ocrconfig -showbackup 2>&1 | head -30; else echo MISSING; fi` : '',
    oh ? `echo '##LSV'; if [ -x ${oh}/bin/lsnrctl ]; then echo OK; ORACLE_HOME=${oh} timeout 20 ${oh}/bin/lsnrctl status 2>&1 | grep -E '^ *(Service |Instance |The listener supports no services|TNS-)' | head -100; else echo MISSING; fi` : '',
    `echo '##KRN'; if dmesg >/dev/null 2>&1; then echo OK; echo OOM:$(dmesg 2>/dev/null | grep -c 'Killed process'); echo IOERR:$(dmesg 2>/dev/null | grep -c -E 'I/O error, dev|Buffer I/O error|blk_update_request: (I/O|critical)'); else echo DENIED; fi`,
    `echo '##RO'; if [ -r /proc/mounts ]; then echo OK; awk '$4 ~ /(^|,)ro(,|$)/ && $3 ~ /^(ext2|ext3|ext4|xfs|btrfs|jfs)$/ {print $2}' /proc/mounts; fi`,
    `echo '##PATH'; for f in /sys/block/sd*/device/state; do [ -r "$f" ] && echo "SD $(echo $f | cut -d/ -f4) $(cat $f 2>/dev/null)"; done; if command -v multipathd >/dev/null 2>&1; then timeout 5 multipathd show paths format '%d %t %T' 2>/dev/null | awk '{print "MP", $0}'; fi`,
    "echo '##FD'; cat /proc/sys/fs/file-nr 2>/dev/null",
    `echo '##THR'; echo TOT:$(awk '{split($4,a,"/"); print a[2]}' /proc/loadavg 2>/dev/null); echo TMAX:$(cat /proc/sys/kernel/threads-max 2>/dev/null); echo PMAX:$(cat /proc/sys/kernel/pid_max 2>/dev/null); echo UL:$(ulimit -u 2>/dev/null); echo UN:$(id -un 2>/dev/null); echo UT:$(ps -Lu "$(id -un)" -o lwp= 2>/dev/null | wc -l)`,
    "echo '##UP'; cat /proc/uptime 2>/dev/null", "echo '##LSN'; ps -eo args 2>/dev/null | grep -c '[t]nslsnr'",
    log ? `echo '##LOG'; S=$(stat -c %s '${log}' 2>/dev/null); echo SIZE:$S; if [ -n "$S" ] && [ "$S" -ge ${o} ] 2>/dev/null; then tail -c +$((${o}+1)) '${log}' 2>/dev/null | grep -E 'TNS-[0-9]{5}' | tail -n 50; fi` : '',
    "echo '##END'"].join('\n');
}
function parseHost(out) {
  const sec = {}; let cur = null;
  for (const ln of String(out || '').split(/\r?\n/)) { const m = /^##([A-Z]+)$/.exec(ln); if (m) { cur = m[1]; sec[cur] = []; } else if (cur) sec[cur].push(ln); }
  const r = {}, fsRows = (lines, isInode) => (lines || []).map(l => /^(\S+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)%\s+(.+)$/.exec(l.trim())).filter(Boolean).map(m => ({ fs: m[1], pct: Number(m[5]), mount: m[6].trim() }));
  r.df = fsRows(sec.DF); r.dfi = fsRows(sec.DFI); if (/windows/i.test(((sec.OS || [])[0] || ''))) r.os = 'windows';
  for (const l of sec.MEM || []) {
    const p = l.trim().split(/\s+/);
    if (p[0] === 'Mem:' && p.length >= 4) { const total = Number(p[1]), free = Number(p[3]), bc = Number(p[5]), av = p[6] !== undefined ? Number(p[6]) : NaN; r.mem = { total, avail: (OSMEM_BASIS === 'free' || !isFinite(av)) ? free + (OSMEM_BASIS === 'free' ? 0 : (isFinite(bc) ? bc : 0)) : av }; }
    if (p[0] === 'Swap:' && p.length >= 3) { const total = Number(p[1]), used = Number(p[2]); if (isFinite(total) && isFinite(used)) r.swap = { total, used }; }
  }
  const vm = ((sec.VM || [])[0] || '').trim().split(/\s+/).map(Number); if (vm.length >= 16 && vm.every(x => isFinite(x))) r.cpu = { id: vm[14], wa: vm[15] };
  const up = Number(((sec.UP || [])[0] || '').split(' ')[0]); if (isFinite(up) && up > 0) r.uptimeSec = up;
  const lsn = Number(((sec.LSN || [])[0] || '').trim()); if (isFinite(lsn)) r.lsn = lsn;
  { const la = ((sec.LA || [])[0] || '').trim().split(/\s+/).map(Number), nc = Number(((sec.LA || [])[1] || '').trim());              // /proc/loadavg + nproc
    if (la.length >= 3 && la.slice(0, 3).every(x => isFinite(x)) && nc > 0) r.la = { l1: la[0], l5: la[1], l15: la[2], cpus: nc }; }
  { const t = (sec.NTP || []).join('\n'), a = /System time\s*:\s*([0-9.]+)\s*seconds/.exec(t), b = /offset\s*=\s*(-?[0-9.]+)/.exec(t);        // chrony: seconds; ntpq: milliseconds
    if (a) r.ntpMs = Math.abs(Number(a[1])) * 1000; else if (b) r.ntpMs = Math.abs(Number(b[1])); }
  { const dev = lines => { const m = {}; for (const l of lines || []) { const p = l.trim().split(/\s+/); if (p.length >= 11 && /^(sd[a-z]+|vd[a-z]+|xvd[a-z]+|nvme\d+n\d+|dm-\d+|md\d+)$/.test(p[2])) m[p[2]] = { io: Number(p[3]) + Number(p[7]), ms: Number(p[6]) + Number(p[10]) }; } return m; };
    const a = dev(sec.DSA), b = dev(sec.DSB), out = [];                                         // two readings 5 seconds apart (around the vmstat sample): average wait per I/O
    for (const d of Object.keys(b)) if (a[d]) { const dio = b[d].io - a[d].io, dms = b[d].ms - a[d].ms; if (dio >= 20 && dms >= 0) out.push({ dev: d, ms: Math.round(dms / dio * 10) / 10, ios: dio }); }
    if (Object.keys(b).length) r.disks = out; }
  { const nets = {}; for (const l of sec.NET || []) { const m = /^\s*([^:\s]+):\s*(.+)$/.exec(l); if (!m || /^(lo|docker\d*|veth\S*|br-\S*|virbr\S*)$/.test(m[1])) continue; const f = m[2].trim().split(/\s+/).map(Number); if (f.length >= 12 && f.every(x => isFinite(x))) nets[m[1]] = f[2] + f[3] + f[10] + f[11]; }
    if (Object.keys(nets).length) r.netCtr = nets; }                                           // cumulative rx/tx errors + drops per interface (the agent turns it into 'last hour')
  { const ok = a => a && (a[0] || '').trim() === 'OK';
    if (ok(sec.CRS)) { const t = sec.CRS.slice(1).map(x => x.trim()).filter(Boolean), on = t.filter(x => /is online/i.test(x)).length, bad = t.filter(x => /Cluster Ready Services|Cluster Synchronization Services|Event Manager/i.test(x) && !/is online/i.test(x)); if (on || bad.length) r.crs = { online: on, bad: bad.slice(0, 5) }; }
    if (ok(sec.VOTE)) { const st = sec.VOTE.slice(1).map(x => /^\s*\d+\.\s+(ONLINE|OFFLINE)\b/.exec(x)).filter(Boolean).map(m => m[1]); if (st.length) r.vote = { total: st.length, offline: st.filter(x => x === 'OFFLINE').length }; }
    if (ok(sec.OCR)) { const re = /(\d{4})\/(\d{2})\/(\d{2}) (\d{2}):(\d{2}):(\d{2})/, tm = x => { const m = re.exec(x); return m ? Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6]) : null; };
      const nowL = (sec.OCR.slice(1).find(x => /^NOW:/.test(x.trim())) || '').replace(/^\s*NOW:/, ''), nowT = tm(nowL), ts = sec.OCR.slice(1).filter(x => !/^\s*NOW:/.test(x)).map(tm).filter(v => v !== null);
      if (nowT !== null && ts.length) r.ocr = { ageH: Math.round(Math.max(0, nowT - Math.max(...ts)) / 360000) / 10, n: ts.length }; }
    if (ok(sec.LSV)) { const t = sec.LSV.slice(1).map(x => x.trim()), inst = t.map(x => /^Instance "([^"]+)", status (\w+)/.exec(x)).filter(Boolean), svc = t.filter(x => /^Service "/.test(x)).length, none = t.some(x => /^The listener supports no services/.test(x));
      if (inst.length || svc || none) r.lsv = { svc, none, ready: inst.filter(m => m[2] === 'READY').length, blocked: inst.filter(m => m[2] === 'BLOCKED').map(m => m[1]) }; } }
  { const k = sec.KRN || []; if ((k[0] || '').trim() === 'OK') { const o = /^OOM:(\d+)/.exec((k[1] || '').trim()), e = /^IOERR:(\d+)/.exec((k[2] || '').trim()); if (o && e) r.krnCtr = { oom: Number(o[1]), io: Number(e[1]) }; } }
  if (sec.RO && (sec.RO[0] || '').trim() === 'OK') r.roMounts = sec.RO.slice(1).map(s => s.trim()).filter(Boolean);
  { const sd = [], mp = []; for (const l of sec.PATH || []) { const a = /^SD (\S+) (\S+)\s*$/.exec(l.trim()), b = /^MP (\S+) (\S+) (\S+)/.exec(l.trim()); if (a) sd.push({ dev: a[1], state: a[2] }); else if (b) mp.push({ dev: b[1], dm: b[2], chk: b[3] }); } if (sd.length || mp.length) r.paths = { sd, mp }; }
  { const p = ((sec.FD || [])[0] || '').trim().split(/\s+/).map(Number); if (p.length >= 3 && isFinite(p[0]) && isFinite(p[2]) && p[2] > 0) r.fd = { used: p[0], max: p[2] }; }
  { const m = {}; for (const l of sec.THR || []) { const x = /^(\w+):(.*)$/.exec(l.trim()); if (x) m[x[1]] = x[2].trim(); }
    const tot = Number(m.TOT), mx = [Number(m.TMAX), Number(m.PMAX)].filter(v => isFinite(v) && v > 0), ut = Number(m.UT), ul = Number(m.UL);
    if (tot > 0 && mx.length) r.thr = { tot, max: Math.min(...mx), user: m.UN || '', n: isFinite(ut) && ut > 0 ? ut : null, limit: isFinite(ul) && ul > 0 ? ul : null }; }
  if (sec.LOG) { const sz = /^SIZE:(\d+)/.exec((sec.LOG[0] || '').trim()); r.log = { size: sz ? Number(sz[1]) : null, lines: sec.LOG.slice(1).filter(Boolean) }; }
  return r;
}
function evaluateHost(h, cfg, ctx) {
  const c = cfg.checks, findings = [], unknown = new Set(), errors = {}, metrics = [], evaluated = new Set();
  const KEYS = ['osSwap', 'fsUsed', 'fsInodes', 'osMem', 'hostCpu', 'hostIowait', 'hostListener', 'listenerErrors', 'hostReboot', 'hostLoad', 'netErrors', 'ntpDrift', 'diskLatency', 'osKernel', 'fsReadonly', 'diskPath', 'osFds', 'osThreads', 'clusterware', 'votingDisk', 'ocrBackup', 'listenerServices'], on = KEYS.filter(k => c[k] && c[k].enabled);
  const out = () => ({ findings, unknown, errors, metrics, evaluated });
  if (!on.length) return out();
  if (!h || h.error) { on.forEach(k => unknown.add(k)); if (h && h.error) errors.host = h.error; return out(); }
  const add = (check, object, severity, title, detail, value) => findings.push({ check, object: object || '', severity, title, detail, value });
  const met = (check, object, value) => { if (value !== null && value !== undefined && isFinite(value)) metrics.push({ check, object: String(object || ''), value }); };
  const seen = k => evaluated.add(k);
  for (const [k, rows, what] of [['fsUsed', h.df, 'space'], ['fsInodes', h.dfi, 'inodes']]) {
    if (!c[k].enabled) continue; if (!rows || !rows.length) { unknown.add(k); continue; } seen(k);
    for (const r of rows) { const sev = levelFor(r.pct, c[k].warn, c[k].crit); met(k, r.mount, r.pct);
      if (sev) add(k, r.mount, sev, `Filesystem ${r.mount} is ${r.pct}% full${k === 'fsInodes' ? ' (inodes)' : ''}`, `Filesystem ${r.mount} (${r.fs}): ${r.pct}% of its ${what} used (warning ≥ ${c[k].warn}%, critical ≥ ${c[k].crit}%).`, r.pct); }
  }
  if (c.osMem.enabled) {
    if (!h.mem || !(h.mem.total > 0)) unknown.add('osMem');
    else { seen('osMem'); const v = Math.round(1000 * (h.mem.total - h.mem.avail) / h.mem.total) / 10, sev = levelFor(v, c.osMem.warn, c.osMem.crit); met('osMem', 'memory', v);
      if (sev) add('osMem', 'memory', sev, `Host memory is ${v}% in use`, `${v}% of the host's RAM is in use, not counting reclaimable cache (warning ≥ ${c.osMem.warn}%, critical ≥ ${c.osMem.crit}%).`, v); }
  }
  if (c.osSwap.enabled && h.swap) {      // swap of the server itself, from 'free -b' (works where V$OSSTAT has no swap statistics)
    seen('osSwap'); const v = h.swap.total > 0 ? Math.round(1000 * h.swap.used / h.swap.total) / 10 : 0, sev = levelFor(v, c.osSwap.warn, c.osSwap.crit); met('osSwap', 'swap', v);
    { const mb = x => Math.round(x / 1048576 * 10) / 10; met('osSwap', 'swap_used_mb', mb(h.swap.used)); met('osSwap', 'swap_free_mb', mb(Math.max(0, h.swap.total - h.swap.used))); met('osSwap', 'swap_total_mb', mb(h.swap.total)); }       // same numbers as 'free': used / free / total
    if (sev) add('osSwap', 'swap', sev, `Swap space is ${v}% used`, `The server uses ${v}% of its swap space (warning ≥ ${c.osSwap.warn}%, critical ≥ ${c.osSwap.crit}%). Heavy swapping makes the database very slow.`, v);
  }
  if (c.hostCpu.enabled || c.hostIowait.enabled) {
    if (!h.cpu) { if (c.hostCpu.enabled) unknown.add('hostCpu'); if (c.hostIowait.enabled) unknown.add('hostIowait'); }
    else {
      if (c.hostCpu.enabled) { seen('hostCpu'); const v = Math.round(100 - h.cpu.id), sev = levelFor(v, c.hostCpu.warn, c.hostCpu.crit); met('hostCpu', 'cpu', v);
        if (sev) add('hostCpu', 'cpu', sev, `Host CPU is ${v}% busy`, `The host CPUs were ${v}% busy during the last 5 seconds sample (warning ≥ ${c.hostCpu.warn}%, critical ≥ ${c.hostCpu.crit}%).`, v); }
      if (c.hostIowait.enabled && h.os === 'windows') unknown.add('hostIowait');         // Windows has no 'iowait'
      else if (c.hostIowait.enabled) { seen('hostIowait'); const v = Math.round(h.cpu.wa), sev = levelFor(v, c.hostIowait.warn, c.hostIowait.crit); met('hostIowait', 'iowait', v);
        if (sev) add('hostIowait', 'iowait', sev, `Host CPUs wait ${v}% of the time for disk`, `I/O wait is ${v}% (warning ≥ ${c.hostIowait.warn}%, critical ≥ ${c.hostIowait.crit}%): the storage is slow or overloaded.`, v); }
    }
  }
  if (c.hostListener.enabled) { if (h.lsn === undefined) unknown.add('hostListener'); else { seen('hostListener'); if (h.lsn === 0) add('hostListener', 'listener', 'CRITICAL', 'No listener process is running on the host', 'There is no tnslsnr process on the database host, so nobody can connect from the network.', 0); } }
  if (c.listenerErrors.enabled && ctx.hasLog) {
    if (h.lsnErr1h === undefined) unknown.add('listenerErrors');
    else { seen('listenerErrors'); const v = h.lsnErr1h, sev = levelFor(v, c.listenerErrors.warn, c.listenerErrors.crit); met('listenerErrors', 'listener.log', v);
      if (sev) add('listenerErrors', 'listener.log', sev, `${v} TNS errors in listener.log in the last hour`, `${v} lines with TNS- errors were added to listener.log in the last hour (warning ≥ ${c.listenerErrors.warn}, critical ≥ ${c.listenerErrors.crit}).`, v); }
  }
  if (c.hostLoad.enabled) {
    if (!h.la) unknown.add('hostLoad');
    else { seen('hostLoad'); const v = Math.round(h.la.l5 / h.la.cpus * 100) / 100, sev = levelFor(v, c.hostLoad.warn, c.hostLoad.crit); met('hostLoad', 'load', v);
      if (sev) add('hostLoad', 'load', sev, `Host load is ${v} per CPU`, `The 5-minute load average is ${h.la.l5} on ${h.la.cpus} CPU(s) = ${v} per CPU (1 min ${h.la.l1}, 15 min ${h.la.l15}; warning ≥ ${c.hostLoad.warn}, critical ≥ ${c.hostLoad.crit}). More runnable processes than CPUs: the server is overloaded.${h.os === 'windows' ? ' (On Windows this is the processor queue length per CPU at this moment, not a load average.)' : ''}`, v); }
  }
  if (c.netErrors.enabled) {
    if (h.os === 'windows' || !h.netHr) unknown.add('netErrors');
    else { seen('netErrors'); for (const r of h.netHr) { const sev = levelFor(r.n, c.netErrors.warn, c.netErrors.crit); met('netErrors', r.iface, r.n);
      if (sev) add('netErrors', r.iface, sev, `Network interface ${r.iface}: ${r.n} errors/drops in the last hour`, `${r.n} receive/transmit errors and dropped packets on ${r.iface} in the last hour (warning ≥ ${c.netErrors.warn}, critical ≥ ${c.netErrors.crit}). Check the cable, switch port, NIC driver and MTU.`, r.n); } }
  }
  if (c.ntpDrift.enabled) {
    if (h.os === 'windows' || h.ntpMs === undefined) unknown.add('ntpDrift');
    else { seen('ntpDrift'); const v = Math.round(h.ntpMs * 10) / 10, sev = levelFor(v, c.ntpDrift.warn, c.ntpDrift.crit); met('ntpDrift', 'clock', v);
      if (sev) add('ntpDrift', 'clock', sev, `The server clock is off by ${v} ms`, `The system clock differs ${v} ms from its time source (warning ≥ ${c.ntpDrift.warn} ms, critical ≥ ${c.ntpDrift.crit} ms). In a RAC / Data Guard setup a drifting clock causes evictions and wrong lag figures. Check chronyd / ntpd.`, v); }
  }
  if (c.diskLatency.enabled) {
    if (h.os === 'windows' || !h.disks) unknown.add('diskLatency');
    else { seen('diskLatency'); for (const r of h.disks) { const sev = levelFor(r.ms, c.diskLatency.warn, c.diskLatency.crit); met('diskLatency', r.dev, r.ms);
      if (sev) add('diskLatency', r.dev, sev, `Disk ${r.dev} answers in ${r.ms} ms per I/O`, `Average wait per I/O on ${r.dev} was ${r.ms} ms over a 5 second sample (${r.ios} I/Os; warning ≥ ${c.diskLatency.warn} ms, critical ≥ ${c.diskLatency.crit} ms). The disk or the storage path is slow or overloaded.`, r.ms); } }
  }
  if (c.osKernel.enabled) {
    if (h.os === 'windows' || !h.krnHr) unknown.add('osKernel');
    else { seen('osKernel');
      for (const [k, label, what] of [['oom', 'OOM-killer kills', 'The kernel killed processes because memory ran out (Oracle processes can be among them)'], ['io', 'disk I/O errors', 'The kernel reported disk I/O errors']]) {
        const v = h.krnHr[k], sev = levelFor(v, c.osKernel.warn, c.osKernel.crit); met('osKernel', label, v);
        if (sev) add('osKernel', label, sev, `${v} ${label} in the kernel log in the last hour`, `${what}: ${v} message(s) in dmesg in the last hour (warning ≥ ${c.osKernel.warn}, critical ≥ ${c.osKernel.crit}).`, v); }
    }
  }
  if (c.fsReadonly.enabled) {
    if (h.os === 'windows' || !h.roMounts) unknown.add('fsReadonly');
    else { seen('fsReadonly'); for (const m of h.roMounts) add('fsReadonly', m, 'CRITICAL', `Filesystem ${m} is mounted read-only`, `/proc/mounts shows ${m} as read-only. Linux does this after a disk / filesystem error; anything that writes to it (datafiles, archive logs, traces) fails.`, 'ro'); }
  }
  if (c.diskPath.enabled) {
    if (h.os === 'windows' || !h.paths) unknown.add('diskPath');
    else { seen('diskPath');
      for (const d of h.paths.sd) if (/^(offline|blocked|transport-offline|cancel|quiesce|deleted)$/.test(d.state)) add('diskPath', d.dev, 'WARNING', `Disk ${d.dev} is ${d.state}`, `/sys/block/${d.dev}/device/state is "${d.state}" (normal: running). With multipath the other paths carry the I/O, otherwise the disk is gone.`, d.state);
      for (const d of h.paths.mp) if (d.dm === 'failed' || d.chk === 'faulty') add('diskPath', d.dev, 'WARNING', `Multipath path ${d.dev} has failed`, `multipathd reports path ${d.dev} as ${d.dm} / ${d.chk}. Redundancy is lost until it is back; if it was the last path the storage is unreachable.`, d.chk); }
  }
  if (c.clusterware.enabled) {
    if (h.os === 'windows' || !h.crs) unknown.add('clusterware');
    else { seen('clusterware'); for (const b of h.crs.bad) add('clusterware', b.slice(0, 80), 'CRITICAL', 'Clusterware problem: ' + b.slice(0, 120), `crsctl check cluster -all reports: ${b}`, 'DOWN'); }
  }
  if (c.votingDisk.enabled) {
    if (h.os === 'windows' || !h.vote) unknown.add('votingDisk');
    else { seen('votingDisk'); if (h.vote.offline > 0) add('votingDisk', 'voting disk', 'CRITICAL', `${h.vote.offline} of ${h.vote.total} voting disk(s) are OFFLINE`, 'crsctl query css votedisk shows a voting disk that is not ONLINE. Without a majority of voting disks a node is evicted.', h.vote.offline); }
  }
  if (c.ocrBackup.enabled) {
    if (h.os === 'windows' || !h.ocr) unknown.add('ocrBackup');
    else { seen('ocrBackup'); const v = h.ocr.ageH, sev = levelFor(v, c.ocrBackup.warn, c.ocrBackup.crit); met('ocrBackup', 'OCR', v);
      if (sev) add('ocrBackup', 'OCR', sev, `The newest OCR backup is ${v} h old`, `ocrconfig -showbackup lists ${h.ocr.n} backup(s); the newest is ${v} hours old (warning ≥ ${c.ocrBackup.warn} h, critical ≥ ${c.ocrBackup.crit} h). Oracle normally takes one every 4 hours.`, v); }
  }
  if (c.listenerServices.enabled) {
    if (h.os === 'windows' || !h.lsv) unknown.add('listenerServices');
    else { seen('listenerServices');
      if (h.lsv.none || (h.lsv.svc > 0 && h.lsv.ready === 0 && !h.lsv.blocked.length)) add('listenerServices', 'listener', 'WARNING', 'The listener has no service in state READY', h.lsv.none ? 'lsnrctl status: "The listener supports no services". The database is not registered; new connections fail with ORA-12514.' : 'lsnrctl status lists services but none with an instance in state READY (only UNKNOWN = static entries). The database is probably not registered.', 0);
      for (const n of h.lsv.blocked) add('listenerServices', n, 'WARNING', `Listener instance ${n} is BLOCKED`, `lsnrctl status shows instance ${n} with status BLOCKED: it does not accept new connections.`, 'BLOCKED'); }
  }
  if (c.osFds.enabled) {
    if (h.os === 'windows' || !h.fd) unknown.add('osFds');
    else { seen('osFds'); const v = Math.round(1000 * h.fd.used / h.fd.max) / 10, sev = levelFor(v, c.osFds.warn, c.osFds.crit); met('osFds', 'file handles', v);
      if (sev) add('osFds', 'file handles', sev, `${v}% of the system file handles are in use`, `${h.fd.used} of ${h.fd.max} file handles (/proc/sys/fs/file-nr) are allocated (warning ≥ ${c.osFds.warn}%, critical ≥ ${c.osFds.crit}%). At the limit nothing can open files or sockets.`, v); }
  }
  if (c.osThreads.enabled) {
    if (h.os === 'windows' || !h.thr) unknown.add('osThreads');
    else { seen('osThreads');
      const t = h.thr, v = Math.round(1000 * t.tot / t.max) / 10, sev = levelFor(v, c.osThreads.warn, c.osThreads.crit); met('osThreads', 'system', v);
      if (sev) add('osThreads', 'system', sev, `${v}% of the system process/thread limit is used`, `${t.tot} processes+threads of at most ${t.max} (warning ≥ ${c.osThreads.warn}%, critical ≥ ${c.osThreads.crit}%). At the limit no new process can start.`, v);
      if (t.n !== null && t.limit !== null) { const u = Math.round(1000 * t.n / t.limit) / 10, s2 = levelFor(u, c.osThreads.warn, c.osThreads.crit), o2 = 'user ' + (t.user || '?'); met('osThreads', o2, u);
        if (s2) add('osThreads', o2, s2, `User ${t.user || '?'} uses ${u}% of its process/thread limit`, `${t.n} threads of the limit ${t.limit} (ulimit -u of the agent's SSH login; warning ≥ ${c.osThreads.warn}%, critical ≥ ${c.osThreads.crit}%). Reaching it gives "fork: retry: resource temporarily unavailable" / ORA-27300.`, u); } }
  }
  if (c.hostReboot.enabled) { if (h.uptimeSec === undefined) unknown.add('hostReboot'); else { seen('hostReboot'); if (h.uptimeSec < 900) add('hostReboot', 'host', 'WARNING', 'The host restarted ' + Math.max(1, Math.round(h.uptimeSec / 60)) + ' minutes ago', 'The server was restarted less than 15 minutes ago (uptime ' + Math.round(h.uptimeSec / 60) + ' min).', Math.round(h.uptimeSec)); } }
  return out();
}

module.exports = function init(app, deps) {
  const log = deps.log || ((...a) => console.log('[alert-agent]', ...a));
  const dir = deps.dataDir || path.join(__dirname, 'alert_agent');
  const CFG_FILE = path.join(dir, 'config.json'), STATE_FILE = path.join(dir, 'state.json');
  try { fs.mkdirSync(dir, { recursive: true }); } catch (e) { log('cannot create data dir:', e.message); }
  // OS passwords for host access are stored ENCRYPTED (AES-256-GCM) in config.json; the random key lives in its own file next to it and is never sent to the browser
  const SECRET_FILE = path.join(dir, 'host.secret');
  const secretKey = () => { let k; try { k = Buffer.from(fs.readFileSync(SECRET_FILE, 'utf8').trim(), 'hex'); } catch (e) { /* create below */ } if (!k || k.length !== 32) { k = crypto.randomBytes(32); fs.writeFileSync(SECRET_FILE, k.toString('hex'), { mode: 0o600 }); } return k; };
  const encPw = s => { const iv = crypto.randomBytes(12), c = crypto.createCipheriv('aes-256-gcm', secretKey(), iv), d = Buffer.concat([c.update(String(s), 'utf8'), c.final()]); return 'v1:' + iv.toString('hex') + ':' + c.getAuthTag().toString('hex') + ':' + d.toString('hex'); };
  const decPw = s => { try { const [v, iv, tag, d] = String(s).split(':'); if (v !== 'v1') return ''; const c = crypto.createDecipheriv('aes-256-gcm', secretKey(), Buffer.from(iv, 'hex')); c.setAuthTag(Buffer.from(tag, 'hex')); return Buffer.concat([c.update(Buffer.from(d, 'hex')), c.final()]).toString('utf8'); } catch (e) { return ''; } };
  // ── optional webhook (Slack / Teams / generic JSON) - one short POST per alert event, never blocks the checks ──
  const hookHint = u => { try { const x = new URL(String(u)); return x.protocol + '//' + x.host + '/…'; } catch (e) { return ''; } };
  const hookOk = u => { try { const x = new URL(String(u)); return (x.protocol === 'https:' || x.protocol === 'http:') && String(u).length <= 600 && !x.username && !x.password && !/^(169\.254\.|\[?fd00:ec2:|metadata\.google\.internal$)/i.test(x.hostname); } catch (e) { return false; } };
  const hookBody = (fmt, a, type) => {
    const sev = a.severity === 'CRITICAL' ? '🔴 CRITICAL' : '🟠 WARNING', head = type === 'CLEARED' ? '✅ Back to normal' : type === 'ESCALATED' ? sev + ' (got worse)' : type === 'ESCALATION' ? sev + ' (not handled)' : type === 'TEST' ? '🔔 Test message' : sev;
    const text = head + ' · ' + (a.dbName || a.dbId) + ' · ' + a.title + (a.detail && type !== 'CLEARED' && type !== 'TEST' ? '\n' + String(a.detail).slice(0, 400) : '');
    if (fmt === 'slack') return { text };
    if (fmt === 'teams') return { '@type': 'MessageCard', '@context': 'http://schema.org/extensions', summary: head, text: text.replace(/\n/g, '<br>') };
    return { event: type, text, alert: { id: a.id, database: a.dbName || a.dbId, check: a.check, object: a.object, severity: a.severity, title: a.title, detail: a.detail, status: a.status, openedAt: a.openedAt } };
  };
  function hookPost(url, body) {
    return new Promise((resolve, reject) => {
      let u; try { u = new URL(url); } catch (e) { return reject(new Error('The webhook address is not valid')); }
      const lib = require(u.protocol === 'https:' ? 'https' : 'http'), data = Buffer.from(JSON.stringify(body));
      const rq = lib.request({ method: 'POST', hostname: u.hostname.replace(/^\[|\]$/g, ''), port: u.port || undefined, path: u.pathname + u.search, headers: { 'Content-Type': 'application/json', 'Content-Length': data.length }, timeout: 8000 }, r => { r.resume(); r.on('end', () => r.statusCode >= 200 && r.statusCode < 300 ? resolve() : reject(new Error('The webhook answered HTTP ' + r.statusCode))); });
      rq.on('timeout', () => rq.destroy(new Error('The webhook did not answer in 8 s'))); rq.on('error', reject); rq.end(data);
    });
  }
  let hookBusy = 0;
  function hookNotify(ev, now) {
    const w = cfg.webhook; if (!w || !w.enabled || !w.url || hookBusy >= 4) return; if (ev.type === 'REMINDER') return;
    const a = state.alerts[ev.alertId]; if (!a || (cfg.muted[a.dbId] && cfg.muted[a.dbId] > now) || activeBlackout(cfg, a.dbId, now)) return;
    hookBusy++; hookPost(w.url, hookBody(w.format, a, ev.type)).then(() => { status.webhook.lastOkAt = Date.now(); status.webhook.lastError = null; }, e => { status.webhook.lastError = String(e && e.message || e).slice(0, 200); status.webhook.lastErrorAt = Date.now(); log('webhook failed:', status.webhook.lastError); }).then(() => { hookBusy--; });
  }
  const pubCfg = c => { const o = Object.assign({}, c, { hosts: {} }); for (const [id, h] of Object.entries(c.hosts || {})) { const x = Object.assign({}, h, { hasPassword: !!h.pw }); delete x.pw; o.hosts[id] = x; } o.autoEvery = {}; for (const [check, keys] of Object.entries(NEEDS)) o.autoEvery[check] = Math.max(...keys.map(k => k === 'sysm' ? 0 : (EVERY[k] || FLOOR_SEC))); delete o.autoEvery.roleChange; o.autoEvery.listenerReach = 0; o.webhook = { enabled: !!(c.webhook && c.webhook.enabled), format: (c.webhook && c.webhook.format) || 'generic', hasUrl: !!(c.webhook && c.webhook.url), hint: hookHint(c.webhook && c.webhook.url) }; o.hostEverySec = HOST_EVERY / 1000; o.minInterval = MIN_INTERVAL; return o; };
  // only ONE agent may run on this data folder (two would send every mail twice): lock file with pid + heartbeat
  const LOCK_FILE = path.join(dir, 'agent.lock');
  const pidAlive = pid => { try { process.kill(pid, 0); return true; } catch (e) { return e.code === 'EPERM'; } };
  try {
    const l = JSON.parse(fs.readFileSync(LOCK_FILE, 'utf8'));
    if (l && l.pid && l.pid !== process.pid && pidAlive(l.pid) && Date.now() - (l.at || 0) < 120000) { log('NOT STARTED: another Alert Agent (pid ' + l.pid + ') already runs on this folder - only one may run, otherwise every mail would be sent twice.'); return { refused: true }; }
  } catch (e) { /* no lock or unreadable = free */ }
  const takeLock = () => { try { fs.writeFileSync(LOCK_FILE, JSON.stringify({ pid: process.pid, at: Date.now() })); } catch (e) {} };
  takeLock(); const lockTimer = setInterval(takeLock, 30000); if (lockTimer.unref) lockTimer.unref();
  process.on('exit', () => { try { const l = JSON.parse(fs.readFileSync(LOCK_FILE, 'utf8')); if (l.pid === process.pid) fs.unlinkSync(LOCK_FILE); } catch (e) {} });

  const readJson = (file, fallback) => {
    try { if (!fs.existsSync(file)) return fallback; return JSON.parse(fs.readFileSync(file, 'utf8')); }
    catch (e) { try { fs.renameSync(file, file + '.corrupt-' + Date.now()); } catch (_) {} log('unreadable', path.basename(file), '- moved aside, starting fresh:', e.message); return fallback; }
  };
  const writeJson = (file, obj) => { const t = file + '.tmp'; let o = obj; if (file === CFG_FILE && obj && obj.webhook && obj.webhook.url && !String(obj.webhook.url).startsWith('v1:')) o = Object.assign({}, obj, { webhook: Object.assign({}, obj.webhook, { url: encPw(obj.webhook.url) }) }); fs.writeFileSync(t, JSON.stringify(o, null, file === CFG_FILE ? 1 : 0), 'utf8'); fs.renameSync(t, file); };   // the webhook address contains a secret token: stored encrypted

  const merge = (base, over) => { const o = clone(base); for (const k of Object.keys(over || {})) { if (o[k] && typeof o[k] === 'object' && !Array.isArray(o[k]) && over[k] && typeof over[k] === 'object') o[k] = merge(o[k], over[k]); else if (over[k] !== undefined) o[k] = over[k]; } return o; };
  let isNewInstall = !fs.existsSync(CFG_FILE);
  const savedCfg = readJson(CFG_FILE, {});
  let cfg = merge(DEFAULT_CONFIG, savedCfg);
  let _hookWasPlain = false;
  if (cfg.webhook && typeof cfg.webhook.url === 'string' && cfg.webhook.url) {
    if (cfg.webhook.url.startsWith('v1:')) { cfg.webhook.url = decPw(cfg.webhook.url); if (!cfg.webhook.url) log('cannot decrypt the webhook address (host.secret changed?) - enter it again in the Alert Agent settings'); }
    else _hookWasPlain = true;
  }
  if (!isNewInstall && (savedCfg.defaultsVersion || 1) < DEFAULTS_VERSION) {
    if ((savedCfg.defaultsVersion || 1) < 2) for (const [k, [w, c]] of Object.entries(OLD_V1)) if (cfg.checks[k] && cfg.checks[k].warn === w && cfg.checks[k].crit === c) { cfg.checks[k].warn = DEFAULT_CONFIG.checks[k].warn; cfg.checks[k].crit = DEFAULT_CONFIG.checks[k].crit; }
    if ((savedCfg.defaultsVersion || 1) < 3 && cfg.confirmations === 2) cfg.confirmations = 1;      // v3: alert on the first sighting
    cfg.repeatCriticalMin = 0; cfg.escalation = { afterMin: 0, emails: '' };                      // v4: no repeat mails, no escalation
    cfg.defaultsVersion = DEFAULTS_VERSION; try { writeJson(CFG_FILE, cfg); } catch (e) {}
  }
  if (isNewInstall) { try { const first = deps.defaultDbIds ? deps.defaultDbIds() : []; cfg.databases = first; writeJson(CFG_FILE, cfg); } catch (e) {} }
  if (_hookWasPlain) { try { writeJson(CFG_FILE, cfg); log('the webhook address was stored as plain text - now encrypted'); } catch (e) { log('cannot encrypt the webhook address:', e.message); } }
  let state = Object.assign({ alerts: {}, pending: {}, outbox: [], samples: {} }, readJson(STATE_FILE, {}));
  // metric history for the trend graphs (every checked value, not only the bad ones): own file, written at most every 10 min
  const METRICS_FILE = path.join(dir, 'metrics.json'); let metrics = readJson(METRICS_FILE, {}); if (!metrics || typeof metrics !== 'object') metrics = {}; let metricsSavedAt = 0;
  function recordMetrics(dbId, list, now) {
    const pre = dbId + '|';
    for (const m of list || []) {
      const k = pre + m.check + '|' + m.object, arr = metrics[k] || (metrics[k] = []);
      if (!arr.length && Object.keys(metrics).filter(x => x.startsWith(pre)).length > 400) { delete metrics[k]; continue; }
      if (!arr.length || now - arr[arr.length - 1][0] >= (m.check === 'tpsRate' ? 5000 : LIVE_METRICS.has(m.check) ? 30000 : 900000)) arr.push([now, m.value]);
      while (arr.length && now - arr[0][0] > 7 * 86400000) arr.shift();
      if (arr.length > 2600) arr.splice(0, arr.length - 2600);
    }
  }
  function saveMetrics(now, force) {
    if (!force && now - metricsSavedAt < 600000) return; metricsSavedAt = now;
    const mon = new Set(cfg.databases.map(String)); for (const k of Object.keys(metrics)) { if (!mon.has(k.split('|')[0])) delete metrics[k]; else if (Array.isArray(metrics[k])) { metrics[k] = thinSeries(metrics[k], now); if (!metrics[k].length) delete metrics[k]; } }
    try { writeJson(METRICS_FILE, metrics); } catch (e) { log('cannot save metrics:', e.message); }
  }
  if (!state.samples) state.samples = {};
  const slowEvery = {};            // 'db|query' -> seconds: a query that takes long on THIS database is run less often (about 5% of the time at most)
  const lastRun = {};              // 'db|query' -> epoch ms of the last run of a heavy check (memory only)
  const cfgFor = id => { const o = cfg.overrides && cfg.overrides[id]; return o && o.checks ? Object.assign({}, cfg, { checks: merge(cfg.checks, o.checks) }) : cfg; };
  const save = () => { try { writeJson(STATE_FILE, state); } catch (e) { log('cannot save state:', e.message); } };

  const status = { get slow() { return Object.entries(slowEvery).map(([k, v]) => ({ db: k.split('|')[0], key: k.split('|')[1], sec: v })); }, limits: { protect: PROTECT_ENABLED, maxConn: MAX_CONN, floorSec: FLOOR_SEC, queryMs: QUERY_MS }, busyDbs: {}, running: false, startedAt: Date.now(), lastCycleAt: null, lastCycleMs: null, cycles: 0, perDb: {}, mail: { lastOkAt: null, lastError: null, queued: 0 }, webhook: { lastOkAt: null, lastError: null } };
  let timer = null, cycleBusy = false;

  const withTimeout = (p, ms, what) => Promise.race([p, new Promise((_, rej) => setTimeout(() => rej(new Error(what + ' timed out after ' + Math.round(ms / 1000) + 's')), ms))]);
  const MAIL_MS = deps.mailTimeoutMs || 60000;
  const mailErr = e => { const m = String(e && e.message || e); return /^send mail timed out/i.test(m) ? 'The mail server did not answer in ' + Math.round(MAIL_MS / 1000) + ' s. The dashboard SERVER probably cannot reach the SMTP server (firewall / blocked port 587 or 465 / wrong SMTP_HOST). Check the server console lines that start with [email].' : m; };
  const PRIV = /ORA-0(0942|1031)\b/;     // table/view missing or insufficient privileges: a check problem, NOT "database down"

  const tcpProbe = (host, port) => new Promise(resolve => {
    const net = require('net'); const sock = net.connect({ host, port: Number(port) || 1521, timeout: 4000 });
    sock.on('connect', () => { sock.destroy(); resolve(true); }); sock.on('timeout', () => { sock.destroy(); resolve(false); }); sock.on('error', () => resolve(false));
  });
  const hostPort = cs => { const h = String(cs || '').match(/HOST\s*=\s*([^)\s]+)/i), p = String(cs || '').match(/PORT\s*=\s*(\d+)/i); return h ? { host: h[1], port: p ? p[1] : '1521' } : null; };

  // OS metrics of the database host over SSH. The read runs in the BACKGROUND (a host that does not answer must never hold back the check rounds);
  // every finished reading is evaluated once, and the round that finds a new reading uses it.
  const hostCache = {}, hostBusy = {};
  async function collectHostNow(id, now) {
    const h = cfg.hosts[id]; state.lsnOff = state.lsnOff || {}; state.lsnErr = state.lsnErr || {};
    const off = state.lsnOff[id];
    try {
      const r = await withTimeout(deps.hostRun(Object.assign({}, h, { password: h.pw ? decPw(h.pw) : undefined }), hostScript(h, off, !!h.local && IS_WIN)), 40000, 'host');
      const p = parseHost(r.out);
      if (!p.df.length && !p.mem && !p.cpu) return { error: 'The host answered, but none of df / free / vmstat returned data (is it a Linux/Unix server?)' };
      if (p.log && p.log.size !== null) {
        const prev = state.lsnErr[id] || [], keep = prev.filter(t => now - t < 3600000);
        if (off === undefined || off === null) state.lsnOff[id] = p.log.size;                      // first run: start reading from here
        else if (p.log.size < off) state.lsnOff[id] = 0;                                           // log was rotated: read the new file from its start next time
        else { state.lsnOff[id] = p.log.size; p.log.lines.forEach(() => keep.push(now)); }
        state.lsnErr[id] = keep; p.lsnErr1h = keep.length;
      }
      if (p.netCtr) {                                              // cumulative error counters -> errors in the last hour (own delta; a reboot resets the series)
        state.netCtr = state.netCtr || {}; const all = state.netCtr[id] || (state.netCtr[id] = {}); p.netHr = [];
        for (const [iface, v] of Object.entries(p.netCtr)) {
          let arr = all[iface] || []; if (arr.length && v < arr[arr.length - 1][1]) arr = [];
          arr.push([now, v]); arr = arr.filter(q => now - q[0] <= 3900000); all[iface] = arr;
          if (arr.length > 1) { const b = arr.find(q => now - q[0] <= 3600000) || arr[0]; p.netHr.push({ iface, n: Math.max(0, v - b[1]) }); }
        }
        if (!p.netHr.length) delete p.netHr;
      }
      if (p.krnCtr) {                                              // dmesg counters (ring buffer) -> events in the last hour by our own delta; the first reading is only the baseline
        state.krnCtr = state.krnCtr || {}; const all = state.krnCtr[id] || (state.krnCtr[id] = {}); p.krnHr = {};
        for (const [k, v] of Object.entries(p.krnCtr)) {
          let arr = all[k] || []; if (arr.length && v < arr[arr.length - 1][1]) arr = [];
          arr.push([now, v]); arr = arr.filter(q => now - q[0] <= 3900000); all[k] = arr;
          if (arr.length > 1) { const b = arr.find(q => now - q[0] <= 3600000) || arr[0]; p.krnHr[k] = Math.max(0, v - b[1]); }
        }
        if (p.krnHr.oom === undefined || p.krnHr.io === undefined) delete p.krnHr;
      }
      return p;
    } catch (e) { return { error: String(e && e.message || e).split('\n')[0] }; }
  }
  // undefined = host access not set up; otherwise { fresh: a new reading (or null), err: the last error (or null) }
  function hostPoll(id, now) {
    const h = (cfg.hosts || {})[id]; if (!h || !h.enabled || !deps.hostRun) return undefined;
    const k = id + '|host';
    if (!hostBusy[id] && (!lastRun[k] || now - lastRun[k] >= HOST_EVERY)) {
      hostBusy[id] = true; lastRun[k] = now;
      collectHostNow(id, now).then(r => { hostCache[id] = { raw: r, at: Date.now(), used: false }; }).catch(() => {}).then(() => { hostBusy[id] = false; });
    }
    const c = hostCache[id]; if (!c) return { fresh: null, err: null };
    const fresh = c.used ? null : c.raw; c.used = true;
    return { fresh, err: c.raw && c.raw.error ? c.raw.error : null };
  }
  // all agent queries pass through here: few at a time overall, and one slow database can never take every slot
  const qWait = [], qPerDb = {}; let qActive = 0;
  const qOk = id => qActive < MAX_CONN && (qPerDb[id] || 0) < Math.max(1, MAX_CONN - 1);
  function qPump() { for (let i = 0; i < qWait.length && qActive < MAX_CONN; i++) { if (qOk(qWait[i].id)) { const w = qWait.splice(i, 1)[0]; i--; w.go(); } } }
  function gate(id, fn) { return new Promise((resolve, reject) => { const w = { id, go: () => { qActive++; qPerDb[id] = (qPerDb[id] || 0) + 1; Promise.resolve().then(fn).then(resolve, reject).then(() => { qActive--; qPerDb[id]--; qPump(); }, () => {}); } }; if (qOk(id)) w.go(); else qWait.push(w); }); }
  const SKIP = {}, HUNG = /timed out|ORA-03156|ORA-03113|ORA-03114|ORA-12170|ORA-12541|ORA-12514|NJS-040|DPI-1067|DPI-1080/;
  async function collect(dbId, dcfg, connStr, opts) {
    opts = opts || {};
    const raw = {}; const t0 = Date.now(), now = t0, stop = { v: false }, deadline = t0 + 90000;
    const run = async (key, sql) => {
      if (stop.v) return;                                  // the database stopped answering: do not pile more queries on it (they stay 'unknown', alerts keep their state)
      try {
        const r = await gate(dbId, () => { if (stop.v || Date.now() > deadline) return SKIP; const q0 = Date.now(); return withTimeout(deps.runQuery(dbId, sql || SQL[key], { callTimeoutMs: QUERY_MS }), QUERY_MS + 5000, key).then(x => { const ms = Date.now() - q0; if (key === 'tpsctr') raw.tpsctrAt = Date.now(); if (key === 'inst') raw.instMs = ms; if (key !== 'inst') { if (ms > 1500) slowEvery[dbId + '|' + key] = Math.min(900, Math.max(30, Math.ceil(ms * 20 / 1000))); else delete slowEvery[dbId + '|' + key]; } return x; }); });
        if (r !== SKIP) raw[key] = r;
      } catch (e) { const m = String(e && e.message || e).split('\n')[0]; raw[key] = { error: m }; if (key !== 'inst' && HUNG.test(m)) { stop.v = true; slowEvery[dbId + '|' + key] = 300; } }
    };
    await run('inst');
    if (!raw.inst) return { skipped: true, raw, ms: Date.now() - t0 };           // waited too long for a free query slot: say nothing about the database this round
    if (raw.inst.error && !PRIV.test(raw.inst.error)) {
      // cannot connect / query: is it the listener/host (nothing answers on the port) or the database itself?
      let where = '';
      const hp = hostPort(connStr);
      if (hp) { const up = await tcpProbe(hp.host, hp.port); where = up ? ` (listener ${hp.host}:${hp.port} answers - the problem is inside the database/service)` : ` (nothing answers on ${hp.host}:${hp.port} - listener or host is down/unreachable)`; }
      return { down: true, error: raw.inst.error + where, raw, ms: Date.now() - t0 };
    }
    const c = dcfg.checks, want = new Set();
    if (c.listenerReach && c.listenerReach.enabled && !opts.protect) {              // can the dashboard server open a connection to the listener port? (a plain TCP connect, nothing is sent)
      const hp = hostPort(connStr), ev = c.listenerReach.every > 0 ? c.listenerReach.every : 0, k = dbId + '|tcp';
      if (hp && !(ev && lastRun[k] && now - lastRun[k] < ev * 900)) { lastRun[k] = now; const p0 = Date.now(), ok = await tcpProbe(hp.host, hp.port); raw.tcp = { ok, host: hp.host, port: hp.port, ms: Date.now() - p0 }; }
    }
    for (const [check, keys] of Object.entries(NEEDS)) if (c[check] && c[check].enabled) keys.forEach(k => want.add(k));
    if (opts.protect) { want.clear(); if (['cpu', 'io', 'load'].some(k => c[k] && c[k].enabled)) want.add('sysm'); }          // protect mode: the database or its server is overloaded -> only the cheapest query
    if (!opts.protect) want.add('tpsctr');        // TPS graph: one tiny counter query every round (commits + rollbacks); the rate is the difference between two rounds
    const dfltEvery = k => k === 'sysm' ? 0 : (EVERY[k] || (deps.floorSec !== undefined ? deps.floorSec : FLOOR_SEC));
    const evOf = k => {                                 // seconds between runs of query k: the 'Check every' you set on the checks that need it, else the automatic schedule
      let exp = Infinity, auto = false;
      for (const [check, keys] of Object.entries(NEEDS)) if (c[check] && c[check].enabled && keys.indexOf(k) >= 0) { const e = c[check].every; if (e > 0) exp = Math.min(exp, e); else auto = true; }
      return exp === Infinity ? dfltEvery(k) : auto ? Math.min(dfltEvery(k), exp) : exp;
    };
    const todo = [];                                   // due queries; run a few at a time (a round used to take a minute because they ran strictly one after another)
    for (const k of want) {
      if (k === 'longrun') {
        const mins = Math.max(1, Math.floor(Number(c.longrun.warn) || 60));
        { const ev = Math.max(evOf('longrun'), slowEvery[dbId + '|longrun'] || 0); if (ev && lastRun[dbId + '|longrun'] && now - lastRun[dbId + '|longrun'] < ev * 900) continue; }
        lastRun[dbId + '|longrun'] = now;
        todo.push(['longrun', `SELECT INST_ID, SID, SERIAL# AS SERIAL, USERNAME, SQL_ID, ROUND(LAST_CALL_ET/60) AS MINS FROM GV$SESSION WHERE STATUS='ACTIVE' AND TYPE='USER' AND USERNAME IS NOT NULL AND LAST_CALL_ET>=${mins * 60} ORDER BY LAST_CALL_ET DESC FETCH FIRST 100 ROWS ONLY`]);
        continue;
      }
      const every = Math.max(evOf(k), slowEvery[dbId + '|' + k] || 0);
      if (every && lastRun[dbId + '|' + k] && now - lastRun[dbId + '|' + k] < every * 900) continue;    // not due yet -> stays "unknown", alerts keep their state
      if (every) lastRun[dbId + '|' + k] = now;
      todo.push([k]);
    }
    {
      let next = 0; const par = Math.min(MAX_CONN, Math.max(1, Number(process.env.AGENT_QUERY_PARALLEL) || 2));
      await Promise.all(Array.from({ length: Math.min(par, todo.length) }, async () => { while (next < todo.length) { const [k2, s2] = todo[next++]; await run(k2, s2); } }));
    }
    if (raw.dlk && !raw.dlk.error && raw.dlk[0]) {            // 'enqueue deadlocks' is a counter since instance start -> deadlocks in the last hour = our own delta
      const v = num(up(raw.dlk[0]).V), key = dbId + '|dlk'; state.counters = state.counters || {};
      let arr = state.counters[key] || []; if (v !== null) { if (arr.length && v < arr[arr.length - 1][1]) arr = []; arr.push([now, v]); arr = arr.filter((p, i) => now - p[0] <= 3600000 || i === arr.length - 1 || (i + 1 < arr.length && now - arr[i + 1][0] <= 3600000)); state.counters[key] = arr; raw.dlkHr = arr.length > 1 ? Math.max(0, v - arr[0][1]) : null; }
    }
    if (raw.tpsctr && !raw.tpsctr.error && raw.tpsctr[0]) {  // TPS = (user commits + user rollbacks) now - at the previous round, divided by the real seconds between the two answers (same as the AWR 'Transactions per second')
      const v = num(up(raw.tpsctr[0]).V), t = raw.tpsctrAt || now, key = dbId + '|tpsc'; state.counters = state.counters || {};
      const prev = (state.counters[key] || [])[0], maxGap = Math.max(120000, (cfg.intervalSec || 60) * 4000);
      if (v !== null) {
        state.counters[key] = [[t, v]];                                    // only the last reading is needed
        if (prev && v >= prev[1] && t > prev[0] && t - prev[0] <= maxGap) raw.tpsRate = Math.round((v - prev[1]) / ((t - prev[0]) / 1000) * 1000) / 1000;   // counter went down (restart / instance down) or the gap is too long -> no point this round
      }
    }
    const ctrPush = (key, vals) => {                         // cumulative counters kept as [time, v1, v2 ...]; a restart (value goes down) starts the series again
      state.counters = state.counters || {}; let arr = state.counters[key] || [];
      if (arr.length && vals.some((v, i) => v < arr[arr.length - 1][i + 1])) arr = [];
      arr.push([now, ...vals]); arr = arr.filter(p => now - p[0] <= 3900000); state.counters[key] = arr; return arr;
    };
    if (raw.rsr && !raw.rsr.error && raw.rsr[0]) {          // 'redo log space requests' since instance start -> in the last hour = our own delta
      const v = num(up(raw.rsr[0]).V);
      if (v !== null) { const arr = ctrPush(dbId + '|rsr', [v]), b = arr.find(p => now - p[0] <= 3600000) || arr[0]; raw.rsrHr = arr.length > 1 ? Math.max(0, v - b[1]) : null; }
    }
    if (raw.gcstat && !raw.gcstat.error) {                  // RAC interconnect: block receive time (centiseconds) / blocks received over the last ~10 minutes, blocks lost in the last hour
      const g = {}; for (const r of raw.gcstat.map(up)) g[String(r.NAME)] = num(r.V) || 0;
      const blocks = (g['gc cr blocks received'] || 0) + (g['gc current blocks received'] || 0), tm = (g['gc cr block receive time'] || 0) + (g['gc current block receive time'] || 0), lost = g['gc blocks lost'] || 0;
      const arr = ctrPush(dbId + '|gc', [blocks, tm, lost]), b10 = arr.find(p => now - p[0] <= 600000) || arr[0], b60 = arr.find(p => now - p[0] <= 3600000) || arr[0], last = arr[arr.length - 1];
      const dB = last[1] - b10[1], dT = last[2] - b10[2];
      raw.gcd = { ms: arr.length > 1 && dB >= 100 ? Math.round(dT * 10 / dB * 10) / 10 : null, lostHr: arr.length > 1 ? Math.max(0, last[3] - b60[3]) : null };
    }
    const cust = opts.protect ? [] : (dcfg.custom || []).filter(x => x.enabled && (!x.dbs || !x.dbs.length || x.dbs.includes('*') || x.dbs.map(String).includes(String(dbId))));
    if (cust.length) {
      raw.custom = {};
      for (const cc of cust) {
        const k = dbId + '|custom|' + cc.id, ev = Math.max(60, Number(cc.everySec) || 300);
        if (lastRun[k] && now - lastRun[k] < ev * 900) continue;            // not due yet -> stays "unknown", alerts keep their state
        lastRun[k] = now;
        const verr = deps.validateSql ? deps.validateSql(cc.sql) : 'Own checks are not available on this server';
        if (verr) { raw.custom[cc.id] = { error: String(verr) }; continue; }
        try { raw.custom[cc.id] = await gate(dbId, () => (stop.v || Date.now() > deadline) ? SKIP : withTimeout(deps.runQuery(dbId, cc.sql, { callTimeoutMs: QUERY_MS }), QUERY_MS + 5000, 'own check')); if (raw.custom[cc.id] === SKIP) delete raw.custom[cc.id]; } catch (e) { raw.custom[cc.id] = { error: String(e && e.message || e).split('\n')[0] }; }
      }
    }
    return { down: false, raw, ms: Date.now() - t0 };
  }

  // keep the agent's own tablespace-usage samples (about every 30 min, 7 days) for the growth forecast
  function recordSamples(dbId, raw, now) {
    if (raw.dbsize && !raw.dbsize.error && raw.dbsize[0]) {         // total datafile size, one point per 30 minutes, for the 'database growth per day' check
      const v = num(up(raw.dbsize[0]).GB);
      if (v !== null) { const k = dbId + '|__dbsize', arr = state.samples[k] || (state.samples[k] = []); if (!arr.length || now - arr[arr.length - 1][0] >= 1800000) arr.push([now, v]); while (arr.length && now - arr[0][0] > 7 * 86400000) arr.shift(); if (arr.length > 400) arr.splice(0, arr.length - 400); }
    }
    if (!raw.ts || raw.ts.error) return;
    for (const r of raw.ts.map(up)) {
      const v = num(r.USED_PCT); if (v === null || !r.OBJ) continue;
      const k = dbId + '|' + r.OBJ, arr = state.samples[k] || (state.samples[k] = []);
      if (!arr.length || now - arr[arr.length - 1][0] >= 1800000) arr.push([now, v]);
      while (arr.length && now - arr[0][0] > 7 * 86400000) arr.shift();
      if (arr.length > 400) arr.splice(0, arr.length - 400);
    }
    const dbs = new Set(cfg.databases); for (const k of Object.keys(state.samples)) if (!dbs.has(k.split('|')[0])) delete state.samples[k];
  }

  function mailHtml(items) {
    const col = s => s === 'CRITICAL' ? '#c0392b' : s === 'WARNING' ? '#d68910' : '#1e8449';
    const tz = cfg.timezone; const fmt = t => { try { return new Date(t).toLocaleString('en-IN', { timeZone: tz, hour12: false }); } catch (e) { return new Date(t).toISOString(); } };
    const rows = items.map(it => `<tr><td style="padding:6px 10px;border-bottom:1px solid #ddd;color:${col(it.event === 'CLEARED' ? 'OK' : it.severity)};font-weight:700">${esc(it.event)}${it.event !== 'CLEARED' ? ' · ' + esc(it.severity) : ''}</td>` +
      `<td style="padding:6px 10px;border-bottom:1px solid #ddd"><b>${esc(it.dbName)}</b><br>${esc(it.title)}<br><span style="color:#666;font-size:12px">${esc(it.detail)}</span>${it.fix && it.event !== 'CLEARED' ? `<br><span style="color:#1a5276;font-size:11px"><b>Suggestion (review before running):</b> ${esc(it.fix)}</span>` : ''}</td>` +
      `<td style="padding:6px 10px;border-bottom:1px solid #ddd;white-space:nowrap;font-size:12px">${esc(fmt(it.at))}</td></tr>`).join('');
    return `<div style="font-family:Arial,sans-serif;font-size:13px"><h3 style="margin:0 0 8px">OraDeck alert</h3><table style="border-collapse:collapse;width:100%">${rows}</table>` +
      `<p style="color:#888;font-size:11px">Sent by the OraDeck Alert Agent. Acknowledge or review alerts in the dashboard → Alert Agent.</p></div>`;
  }

  // who gets the mail for one outbox item: main addresses + that database's own addresses (every severity) + critical-only addresses (CRITICAL alerts only); escalation mails keep their own list
  const splitMails = s => String(s || '').split(',').map(x => x.trim()).filter(Boolean);
  function recipientsFor(o) {
    if (o.to) return String(o.to).trim();
    const a = state.alerts[o.alertId]; if (!a) return '';
    const set = new Set(splitMails(cfg.emails)); splitMails(((cfg.routing || {}).dbEmails || {})[String(a.dbId)]).forEach(x => set.add(x));
    if (a.severity === 'CRITICAL') splitMails((cfg.routing || {}).criticalOnlyEmails).forEach(x => set.add(x));
    return Array.from(set).sort().join(', ');
  }
  // local calendar date / hour / weekday in the configured time zone
  function localNow(now) {
    const p = {}; new Intl.DateTimeFormat('en-US', { timeZone: cfg.timezone, year: 'numeric', month: '2-digit', day: '2-digit', weekday: 'short', hour: '2-digit', hourCycle: 'h23' }).formatToParts(new Date(now)).forEach(x => { p[x.type] = x.value; });
    return { date: p.year + '-' + p.month + '-' + p.day, hour: +p.hour, dow: ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'].indexOf(p.weekday) };
  }
  // summary mail (what happened in the last 24 h / 7 days, what is open now)
  function reportHtml(since, label, now) {
    const tz = cfg.timezone, fmt = t => { try { return new Date(t).toLocaleString('en-IN', { timeZone: tz, hour12: false }); } catch (e) { return new Date(t).toISOString(); } };
    const names = new Map(deps.listDbs().map(d => [String(d.id), d.name])), all = Object.values(state.alerts), mon = cfg.databases.map(String);
    const open = all.filter(a => a.status !== 'CLEARED' && mon.includes(String(a.dbId)));
    const rows = mon.map(id => {
      const mine = all.filter(a => String(a.dbId) === id), o = open.filter(a => String(a.dbId) === id), st = status.perDb[id] || {};
      const opened = mine.filter(a => a.openedAt >= since).length, cleared = mine.filter(a => a.status === 'CLEARED' && a.clearedAt >= since).length;
      const crit = o.filter(a => a.severity === 'CRITICAL').length, warn = o.length - crit;
      const stx = st.state === 'OK' ? 'OK' : st.state === 'muted' ? 'Maintenance' : st.state === 'DOWN' ? 'NOT REACHABLE' : st.state || 'waiting';
      return `<tr><td style="padding:5px 9px;border-bottom:1px solid #ddd"><b>${esc(names.get(id) || id)}</b></td><td style="padding:5px 9px;border-bottom:1px solid #ddd">${esc(stx)}</td><td style="padding:5px 9px;border-bottom:1px solid #ddd;color:${crit ? '#c0392b' : '#333'}">${crit}</td><td style="padding:5px 9px;border-bottom:1px solid #ddd;color:${warn ? '#d68910' : '#333'}">${warn}</td><td style="padding:5px 9px;border-bottom:1px solid #ddd">${opened}</td><td style="padding:5px 9px;border-bottom:1px solid #ddd">${cleared}</td></tr>`;
    }).join('');
    const freq = {}; all.filter(a => a.openedAt >= since && mon.includes(String(a.dbId))).forEach(a => { const k = a.title.replace(/[\d.]+/g, '#'); freq[k] = (freq[k] || 0) + 1; });
    const top = Object.entries(freq).sort((x, y) => y[1] - x[1]).slice(0, 5).map(([k, n]) => `<li>${esc(k)} - ${n}x</li>`).join('');
    const list = open.sort((x, y) => sevRank(y.severity) - sevRank(x.severity)).slice(0, 40).map(a => `<li><b style="color:${a.severity === 'CRITICAL' ? '#c0392b' : '#d68910'}">${esc(a.severity)}</b> ${esc(names.get(String(a.dbId)) || a.dbName)}: ${esc(a.title)} <span style="color:#888">(open since ${esc(fmt(a.openedAt))}${a.status === 'ACK' ? ', acknowledged' : ''})</span></li>`).join('');
    return `<div style="font-family:Segoe UI,Arial,sans-serif;max-width:760px"><h2 style="margin:0 0 4px">OraDeck ${esc(label)} report</h2><div style="color:#666;font-size:12px;margin-bottom:12px">Period: ${esc(fmt(since))} → ${esc(fmt(now))} (${esc(tz)})</div>` +
      `<table style="border-collapse:collapse;width:100%;font-size:13px"><tr style="background:#f2f3f5;text-align:left"><th style="padding:6px 9px">Database</th><th style="padding:6px 9px">State</th><th style="padding:6px 9px">Open critical</th><th style="padding:6px 9px">Open warning</th><th style="padding:6px 9px">Opened in period</th><th style="padding:6px 9px">Cleared in period</th></tr>${rows || '<tr><td colspan="6" style="padding:8px">No database is monitored.</td></tr>'}</table>` +
      `<h3 style="margin:16px 0 4px;font-size:14px">Most frequent problems in the period</h3><ul style="margin:0;padding-left:18px;font-size:13px">${top || '<li>None - no alert was opened.</li>'}</ul>` +
      `<h3 style="margin:16px 0 4px;font-size:14px">Open right now (${open.length})</h3><ul style="margin:0;padding-left:18px;font-size:13px">${list || '<li>Nothing open. All checks are within their limits.</li>'}</ul>` +
      `<p style="color:#888;font-size:11px;margin-top:16px">Sent by the OraDeck Alert Agent.</p></div>`;
  }
  async function sendReport(now, force) {
    const rp = cfg.report || {}, to = String(rp.emails || '').trim() || String(cfg.emails || '').trim();
    if (!to) throw new Error('No e-mail address configured for the report');
    const weekly = rp.frequency === 'weekly', since = now - (weekly ? 7 : 1) * 86400000, label = weekly ? 'weekly' : 'daily';
    await withTimeout(deps.sendMail(to, `[OraDeck] ${label} report - ${localNow(now).date}`, reportHtml(since, label, now)), MAIL_MS, 'send mail');
  }
  async function maybeReport(now) {
    const rp = cfg.report || {}; if (!rp.enabled) return;
    let ln; try { ln = localNow(now); } catch (e) { return; }
    if (state.lastReport === ln.date || ln.hour < rp.hour || (rp.frequency === 'weekly' && ln.dow !== 1)) return;
    try { await sendReport(now); state.lastReport = ln.date; save(); status.mail.lastError = null; }
    catch (e) { status.mail.lastError = 'Report not sent: ' + mailErr(e).slice(0, 300); log('report failed (will retry next cycle):', status.mail.lastError); }
  }

  // sends what is waiting in the outbox as ONE mail per recipient list; keeps it queued (retried next cycle) if sending fails
  async function flushOutbox() {
    status.mail.queued = state.outbox.length;
    if (!state.outbox.length) return;
    const now = Date.now();
    state.outbox = state.outbox.filter(o => now - o.at < 72 * 3600000);       // give up only on very old ones (3 days); a mail server outage must not drop alerts
    const groups = new Map();
    for (const o of state.outbox) { const to = recipientsFor(o); if (!groups.has(to)) groups.set(to, []); groups.get(to).push(o); }
    if (groups.has('')) { status.mail.lastError = 'No e-mail address configured - alerts are only shown in the dashboard'; groups.delete(''); }
    for (const [to, list] of groups) {
      const items = list.map(o => { const a = state.alerts[o.alertId]; return a ? { event: o.type, severity: a.severity, dbName: a.dbName, title: a.title, detail: a.detail, fix: a.fix, at: o.at } : null; }).filter(Boolean);
      if (!items.length) { state.outbox = state.outbox.filter(o => !list.includes(o)); continue; }
      const worst = items.some(i => i.severity === 'CRITICAL' && i.event !== 'CLEARED') ? 'CRITICAL' : items.some(i => i.event !== 'CLEARED') ? 'WARNING' : 'CLEARED';
      const dbs = [...new Set(items.map(i => i.dbName))].join(', ');
      const esc2 = list.some(o => o.type === 'ESCALATION') ? 'ESCALATION - not acknowledged: ' : '';
      const subject = `[OraDeck] ${esc2}${worst}: ${items.length} alert event(s) - ${dbs}`.slice(0, 200);
      try {
        await withTimeout(deps.sendMail(to, subject, mailHtml(items)), MAIL_MS, 'send mail');
        for (const o of list) { const a = state.alerts[o.alertId]; if (a && o.type !== 'CLEARED' && o.type !== 'ESCALATION') a.notifiedAt = now; }
        state.outbox = state.outbox.filter(o => !list.includes(o)); status.mail.lastOkAt = now; status.mail.lastError = null;
      } catch (e) { status.mail.lastError = mailErr(e).slice(0, 400); list.forEach(o => o.attempts++); log('mail failed (will retry):', status.mail.lastError); }
    }
    status.mail.queued = state.outbox.length;
    save();
  }

  // alerts of databases that are NOT (or no longer) monitored are closed - otherwise they would stay on the dashboard forever
  function closeUnmonitored() {
    const mon = new Set(cfg.databases.map(String)), now = Date.now(); let n = 0;
    for (const a of Object.values(state.alerts)) if (a.status !== 'CLEARED' && !mon.has(String(a.dbId))) { a.status = 'CLEARED'; a.clearedAt = now; a.stopped = true; hist(a, 'CLEARED', 'system', 'Monitoring of this database was stopped', now); n++; }
    for (const k of Object.keys(state.pending)) if (!mon.has(k.split('|')[0])) delete state.pending[k];
    if (n) save();
    return n;
  }
  const dbBusy = {}; let mailBusy = false, lastSaveAt = 0, dirty = false;
  const guard = {};                 // per database: failures in a row, next allowed check, protect mode, last server readings
  async function cycle(onlyId) {                       // onlyId given (manual "Run check now" for ONE database): only that database is checked
    if (cycleBusy) return;
    cycleBusy = true; const t0 = Date.now();
    try {
      closeUnmonitored();
      const registry = deps.listDbs(); const byId = new Map(registry.map(d => [d.id, d]));
      const now = Date.now();
      // every database is checked on its own: one that is slow or hangs never holds back the others (it is simply skipped until its previous check has ended)
      const runDb = async id => {
        const db = byId.get(id);
        if (!db) { status.perDb[id] = { state: 'missing', error: 'Database is no longer registered', at: now }; return; }
        const bo = activeBlackout(cfg, id, now); if (bo) { status.perDb[id] = { state: 'muted', until: bo.until, name: db.name, at: now, blackout: bo.note || 'scheduled maintenance window' }; return; }
        if (cfg.muted[id] && cfg.muted[id] > now) { status.perDb[id] = { state: 'muted', until: cfg.muted[id], name: db.name, at: now }; return; }
        if (cfg.muted[id]) delete cfg.muted[id];
        const gd = guard[id] || (guard[id] = { fails: 0, nextAt: 0, protect: false, why: '', hostCpu: null, osMem: null, hostAt: 0 }), ivMs = cfg.intervalSec * 1000;
        if (onlyId) gd.nextAt = 0;                                                                                         // a manual check ignores the "database was down, wait a little" pause
        if (gd.nextAt > now) { const sp = status.perDb[id]; if (sp) sp.retryAt = gd.nextAt; return; }                // backing off (database down, or protect mode)
        try {
          const dcfg = cfgFor(id);
          const res = await withTimeout(collect(id, dcfg, db.connStr, { protect: gd.protect }), 100000, 'collection');
          if (res.skipped) { status.perDb[id] = Object.assign({}, status.perDb[id] || { name: db.name }, { waiting: true }); return; }
          let result;
          if (res.down) {
            // availability finding; every other check on this database is "unknown" (alerts stay as they are)
            result = { findings: [], unknown: new Set([...Object.keys(dcfg.checks), ...(dcfg.custom || []).map(x => 'custom:' + x.id)]), errors: {} };
            if (dcfg.checks.availability.enabled) { result.unknown.delete('availability'); result.findings.push({ check: 'availability', object: 'connection', severity: 'CRITICAL', title: 'Database is not reachable', detail: 'Cannot connect / query: ' + res.error, value: null }); }
            status.perDb[id] = { state: 'DOWN', name: db.name, error: res.error, at: now, ms: res.ms };
            gd.fails++; gd.protect = false; gd.nextAt = now + Math.min(Math.max(ivMs, 60000), ivMs * Math.pow(2, Math.min(gd.fails, 4))) - 1000;      // a database that is down is asked less and less often (10 s -> 20 -> 40 -> 60 s), not hammered
          } else {
            recordSamples(id, res.raw, now);
            result = evaluate(res.raw, dcfg, { now, dbId: id, samples: obj => state.samples[id + '|' + obj] || [], mem: ((state.mem = state.mem || {})[id] = state.mem[id] || {}), touch: () => { dirty = true; } });
            recordMetrics(id, result.metrics, now);
            if (dcfg.checks.availability.enabled) result.unknown.delete('availability');
            gd.fails = 0; gd.nextAt = 0;
            const mv = (arr, k) => { const m = (arr || []).find(x => x.check === k); return m ? m.value : null; }, cpuNow = mv(result.metrics, 'cpu');
            gd.cpu = cpuNow;
            const errs = Object.entries(result.errors).map(([k, v]) => k + ': ' + v);
            status.perDb[id] = { state: errs.length ? 'PARTIAL' : 'OK', name: db.name, checkErrors: result.errors, error: errs.join(' | ') || null, findings: result.findings.length, at: now, ms: res.ms };
          }
          const hs = hostPoll(id, now);
          if (hs !== undefined) {
            const hres = evaluateHost(hs.fresh, dcfg, { hasLog: !!((cfg.hosts[id] || {}).listenerLog) });
            result.findings.push(...hres.findings); hres.unknown.forEach(x => result.unknown.add(x)); hres.evaluated.forEach(x => result.unknown.delete(x)); recordMetrics(id, hres.metrics, now);
            const sp = status.perDb[id]; if (sp) sp.findings = result.findings.length;
            { const mv2 = k => { const m = (hres.metrics || []).find(x => x.check === k); return m ? m.value : null; }, a = mv2('hostCpu'), b = mv2('osMem'); if (a !== null) { gd.hostCpu = a; gd.hostAt = now; } if (b !== null) { gd.osMem = b; gd.hostAt = now; } }
            const herr = hs.err || hres.errors.host;
            if (sp && herr) { sp.checkErrors = Object.assign({}, sp.checkErrors, { host: herr }); if (sp.state === 'OK') sp.state = 'PARTIAL'; sp.error = [sp.error, 'host: ' + herr].filter(Boolean).join(' | '); }
          }
          if (!res.down && PROTECT_ENABLED) {                   // protect mode (only if AGENT_PROTECT=on; by default every check keeps running under load): when the database or its server is overloaded the agent steps back to one cheap query every 30 s
            const lim = gd.protect ? PROTECT_OFF : PROTECT_ON, fresh = now - gd.hostAt < 240000, why = [];
            if (gd.cpu !== null && gd.cpu !== undefined && gd.cpu >= lim[0]) why.push('database CPU ' + Math.round(gd.cpu) + '%');
            if (fresh && gd.hostCpu !== null && gd.hostCpu >= lim[1]) why.push('server CPU ' + Math.round(gd.hostCpu) + '%');
            if (fresh && gd.osMem !== null && gd.osMem >= lim[2]) why.push('server memory ' + Math.round(gd.osMem) + '%');
            if (why.length && !gd.protect) log('protect mode ON for', id, '-', why.join(', '));
            if (!why.length && gd.protect) log('protect mode OFF for', id);
            gd.protect = why.length > 0; gd.why = why.join(', '); if (gd.protect) gd.nextAt = now + Math.max(0, 30000 - 1000);
            const sp = status.perDb[id]; if (sp) { sp.protect = gd.protect ? gd.why : null; }
          }
          const events = applyFindings(state, db, result, dcfg, now);
          if (events.length) dirty = true;
          for (const ev of events) { state.outbox.push({ alertId: ev.alertId, type: ev.type, at: ev.at, attempts: 0 }); try { hookNotify(ev, now); } catch (e) {} }
        } catch (e) { status.perDb[id] = { state: 'ERROR', name: db.name, error: String(e && e.message || e), at: now }; log('cycle error for', id, e && e.message); }
      };
      const tasks = [];
      for (const id of cfg.databases) {
        if (onlyId && id !== onlyId) continue;
        if (dbBusy[id]) continue;                                   // its previous collection is still running: alerts stay as they are
        dbBusy[id] = true; status.busyDbs[id] = { since: Date.now(), name: (byId.get(id) || {}).name || id };
        tasks.push(runDb(id).catch(e => log('database task failed:', id, e && e.message)).then(() => { dbBusy[id] = false; delete status.busyDbs[id]; }));
      }
      // the round waits for the databases, but never longer than the check interval (at most 20 s); slow ones carry on in the background
      const wait = Math.min(20000, Math.max(3000, cfg.intervalSec * 1000));
      await Promise.race([Promise.all(tasks), new Promise(r => { const tm = setTimeout(r, wait); if (tm.unref) tm.unref(); })]);
      for (const ev of escalate(state, cfg, now, id => (cfg.muted[id] && cfg.muted[id] > now) || activeBlackout(cfg, id, now))) dirty = true, state.outbox.push({ alertId: ev.alertId, type: ev.type, at: ev.at, attempts: 0, to: ev.to }), (() => { try { hookNotify(ev, now); } catch (e) {} })();
      // housekeeping
      const cutoff = now - 30 * 86400000;
      for (const [id, a] of Object.entries(state.alerts)) if (a.status === 'CLEARED' && a.clearedAt < cutoff) delete state.alerts[id];
      if (dirty || Date.now() - lastSaveAt >= 60000) { dirty = false; lastSaveAt = Date.now(); save(); }          // the state file is written on changes, otherwise once a minute (not every 10 s)
      saveMetrics(now);
      if (!mailBusy) { mailBusy = true; const mp = (async () => { try { await flushOutbox(); await maybeReport(now); } catch (e) { log('mail step failed:', e && e.message); } })().then(() => { mailBusy = false; }); await Promise.race([mp, new Promise(r => { const tm = setTimeout(r, 8000); if (tm.unref) tm.unref(); })]); }
    } catch (e) { log('cycle failed:', e && e.stack || e); }
    status.lastCycleAt = Date.now(); status.lastCycleMs = status.lastCycleAt - t0; status.cycles++; cycleBusy = false;
  }

  function schedule(delayMs) {
    if (timer) clearTimeout(timer);
    status.running = !!cfg.enabled;
    if (!cfg.enabled) return;
    timer = setTimeout(async () => { const s0 = Date.now(); try { await cycle(); } finally { schedule(Math.max(1000, cfg.intervalSec * 1000 - (Date.now() - s0))); } }, delayMs);
    if (timer.unref) timer.unref();
  }

  // ── validation of config coming from the browser ───────────────────────────────────────────
  function applyConfig(body) {
    const errs = [], next = clone(cfg), b = body || {};
    if (b.enabled !== undefined) next.enabled = !!b.enabled;
    if (b.intervalSec !== undefined) { const v = Math.round(Number(b.intervalSec)); if (!(v >= MIN_INTERVAL && v <= 2000000)) errs.push('Interval must be a number of seconds, at least ' + MIN_INTERVAL + ' (shorter would load the database too much; timers cannot go beyond about 23 days)'); else next.intervalSec = v; }
    if (b.emails !== undefined) {
      const list = String(b.emails).split(',').map(s => s.trim()).filter(Boolean);
      if (list.length > 10) errs.push('At most 10 e-mail addresses');
      else if (list.some(x => !/^[^\s@,;<>]+@[^\s@,;<>]+\.[^\s@,;<>]+$/.test(x))) errs.push('One of the e-mail addresses is not valid');
      else next.emails = list.join(', ');
    }
    const mailList = (s, what) => { const l = splitMails(s); if (l.length > 10) { errs.push(what + ': at most 10 e-mail addresses'); return null; } if (l.some(x => !/^[^\s@,;<>]+@[^\s@,;<>]+\.[^\s@,;<>]+$/.test(x))) { errs.push(what + ': one of the e-mail addresses is not valid'); return null; } return l.join(', '); };
    if (b.routing && typeof b.routing === 'object') {
      const out = { dbEmails: {}, criticalOnlyEmails: (next.routing || {}).criticalOnlyEmails || '' }, known = new Set(deps.listDbs().map(d => String(d.id)));
      if (b.routing.criticalOnlyEmails !== undefined) { const v = mailList(b.routing.criticalOnlyEmails, 'Critical-only addresses'); if (v !== null) out.criticalOnlyEmails = v; }
      const src = b.routing.dbEmails !== undefined ? b.routing.dbEmails : ((next.routing || {}).dbEmails || {});
      if (src && typeof src === 'object') for (const [id, v] of Object.entries(src)) { if (!known.has(String(id))) continue; const l = mailList(v, 'Database addresses'); if (l) out.dbEmails[String(id)] = l; }
      next.routing = out;
    }
    if (b.report && typeof b.report === 'object') {
      const r = b.report, out = Object.assign({}, next.report);
      if (r.enabled !== undefined) out.enabled = !!r.enabled;
      if (r.frequency !== undefined) { if (!['daily', 'weekly'].includes(r.frequency)) errs.push('Report: frequency must be daily or weekly'); else out.frequency = r.frequency; }
      if (r.hour !== undefined) { const h = Number(r.hour); if (!(Number.isInteger(h) && h >= 0 && h <= 23)) errs.push('Report: hour must be 0 - 23'); else out.hour = h; }
      if (r.emails !== undefined) { const v = mailList(r.emails, 'Report addresses'); if (v !== null) out.emails = v; }
      next.report = out;
    }
    if (b.databases !== undefined) {
      const ids = new Set(deps.listDbs().map(d => d.id));
      if (!Array.isArray(b.databases)) errs.push('Unknown database in the selection');
      else {   // ids already saved earlier are tolerated (database may have been removed from the registry since); brand-new unknown ids are still rejected. Stale ids that are no longer sent simply drop out.
        const already = new Set((cfg.databases || []).map(String)), bad = b.databases.filter(x => !ids.has(String(x)) && !already.has(String(x)));
        if (bad.length) errs.push('Unknown database in the selection: ' + bad.map(String).join(', ')); else next.databases = Array.from(new Set(b.databases.map(String)));
      }
    }
    for (const k of ['repeatCriticalMin']) if (b[k] !== undefined) { const v = Number(b[k]); if (!(v >= 0 && v <= 10080)) errs.push(k + ' out of range'); else next[k] = Math.round(v); }
    for (const k of ['confirmations', 'clearAfter']) if (b[k] !== undefined) { const v = Number(b[k]); if (!(v >= 1 && v <= 10)) errs.push(k + ' must be 1-10'); else next[k] = Math.round(v); }
    if (b.timezone !== undefined) { try { new Date().toLocaleString('en-IN', { timeZone: String(b.timezone) }); next.timezone = String(b.timezone); } catch (e) { errs.push('Unknown time zone'); } }
    const checkPatch = (base, patch, label) => {
      for (const [name, v] of Object.entries(patch)) {
        if (BADKEY.has(name) || !hasOwn(base, name) || !v || typeof v !== 'object') { errs.push('Unknown check ' + name); continue; }
        if (v.enabled !== undefined) base[name].enabled = !!v.enabled;
        if (v.every !== undefined) {
          const n = (v.every === null || v.every === '' || v.every === 0 || v.every === '0') ? 0 : numIn(v.every);
          if (!(n === 0 || (Number.isInteger(n) && n >= MIN_INTERVAL && n <= 3600))) errs.push(label + name + ': "Check every" must be Automatic or ' + MIN_INTERVAL + ' to 3600 seconds'); else base[name].every = n;
        }
        for (const f of ['warn', 'crit']) if (v[f] !== undefined) { const n = numIn(v[f]); if (!isFinite(n) || n < 0 || n > 1e6) errs.push(label + name + '.' + f + ' is not a valid number'); else base[name][f] = n; }
        const c = base[name];
        if (c.warn !== undefined && c.crit !== undefined) {
          if (LOWER_WORSE.has(name) ? c.warn < c.crit : c.warn > c.crit) errs.push(label + name + ': ' + (LOWER_WORSE.has(name) ? 'warning must not be lower than critical (for this check a LOWER number is worse)' : 'warning must not be higher than critical'));
        }
        if (PCT_CHECKS.has(name) && c.crit > 100) errs.push(label + name + ': percent cannot exceed 100');
      }
    };
    if (b.resetChecks === true) next.checks = clone(DEFAULT_CONFIG.checks);
    if (b.checks && typeof b.checks === 'object') checkPatch(next.checks, b.checks, '');
    if (b.overrides && typeof b.overrides === 'object') {
      const ids = new Set(deps.listDbs().map(d => d.id));
      for (const [dbId, ov] of Object.entries(b.overrides)) {
        if (!ids.has(dbId)) { errs.push('Unknown database in overrides'); continue; }
        if (ov === null) { delete next.overrides[dbId]; continue; }
        const merged = merge(next.checks, (next.overrides[dbId] || {}).checks || {});
        checkPatch(merged, (ov && ov.checks) || {}, dbId + ': ');
        // store only what differs from the defaults
        const diff = {};
        for (const [name, v] of Object.entries(merged)) { const d = {}; for (const f of Object.keys(v)) if (v[f] !== next.checks[name][f] && !(f === 'every' && !v[f] && !next.checks[name][f])) d[f] = v[f]; if (Object.keys(d).length) diff[name] = d; }
        if (Object.keys(diff).length) next.overrides[dbId] = { checks: diff }; else delete next.overrides[dbId];
      }
    }
    const allIds = new Set(deps.listDbs().map(d => String(d.id))), okDb = x => x === '*' || allIds.has(String(x)), rid = () => crypto.randomBytes(4).toString('hex');
    if (b.blackouts !== undefined) {
      if (!Array.isArray(b.blackouts) || b.blackouts.length > 50) errs.push('At most 50 maintenance windows');
      else {
        const out = []; const hm = /^([01]?\d|2[0-3]):[0-5]\d$/;
        for (const w of b.blackouts) {
          if (!w || !okDb(w.db)) { errs.push('Maintenance window: unknown database'); continue; }
          const days = Array.from(new Set((Array.isArray(w.days) ? w.days : []).map(Number))).filter(d => Number.isInteger(d) && d >= 0 && d <= 6).sort();
          if (!days.length) { errs.push('Maintenance window: pick at least one day'); continue; }
          if (!hm.test(String(w.from)) || !hm.test(String(w.to)) || String(w.from) === String(w.to)) { errs.push('Maintenance window: start and end time must be different HH:MM values'); continue; }
          out.push({ id: String(w.id || rid()).slice(0, 20), db: String(w.db), days, from: String(w.from), to: String(w.to), enabled: w.enabled !== false, note: String(w.note || '').slice(0, 100) });
        }
        next.blackouts = out;
      }
    }
    if (b.objRules !== undefined) {
      if (!Array.isArray(b.objRules) || b.objRules.length > 200) errs.push('At most 200 object rules');
      else {
        const out = [], OBJ_CHECKS = ['tablespace', 'temp', 'fra', 'asm', 'growth'];
        for (const r of b.objRules) {
          if (!r || !okDb(r.db) || !OBJ_CHECKS.includes(r.check) || !String(r.object || '').trim() || String(r.object).length > 128) { errs.push('Object rule: database, check or object name is not valid'); continue; }
          const o = { db: String(r.db), check: r.check, object: String(r.object).trim() };
          if (r.ignore) o.ignore = true;
          else {
            const w = numIn(r.warn), c2 = numIn(r.crit);
            if (!isFinite(w) || !isFinite(c2) || w < 0 || c2 < 0) { errs.push('Object rule ' + o.object + ': warning and critical must be numbers'); continue; }
            if (LOWER_WORSE.has(r.check) ? w < c2 : w > c2) { errs.push('Object rule ' + o.object + ': ' + (LOWER_WORSE.has(r.check) ? 'warning must not be lower than critical (for this check a LOWER number is worse)' : 'warning must not be higher than critical')); continue; }
            if (PCT_CHECKS.has(r.check) && c2 > 100) { errs.push('Object rule ' + o.object + ': percent cannot exceed 100'); continue; }
            o.warn = w; o.crit = c2;
          }
          out.push(o);
        }
        next.objRules = out;
      }
    }
    if (b.custom !== undefined) {
      if (!Array.isArray(b.custom) || b.custom.length > 30) errs.push('At most 30 own checks');
      else {
        const out = [];
        for (const x of b.custom) {
          const name = String((x && x.name) || '').trim(), sql = String((x && x.sql) || '').trim().replace(/;\s*$/, '');
          if (!name || name.length > 60) { errs.push('Own check: name is required (max 60 characters)'); continue; }
          const verr = deps.validateSql ? deps.validateSql(sql) : 'Own checks are not available on this server';
          if (verr) { errs.push('Own check "' + name + '": ' + verr); continue; }
          if (!/^\s*(select|with)\b/i.test(sql)) { errs.push('Own check "' + name + '": the SQL must be a SELECT'); continue; }
          const w = numIn(x.warn), c2 = numIn(x.crit), low = x.dir === 'low';
          if (!isFinite(w) || !isFinite(c2)) { errs.push('Own check "' + name + '": warning and critical must be numbers'); continue; }
          if (low ? w < c2 : w > c2) { errs.push('Own check "' + name + '": ' + (low ? 'warning must not be lower than critical (lower is worse)' : 'warning must not be higher than critical')); continue; }
          const dbs = (Array.isArray(x.dbs) && x.dbs.length ? x.dbs : ['*']).map(String); if (!dbs.every(okDb)) { errs.push('Own check "' + name + '": unknown database'); continue; }
          const every = Number(x.everySec); if (!(every >= 60 && every <= 86400)) { errs.push('Own check "' + name + '": run interval must be 60 - 86400 seconds'); continue; }
          out.push({ id: String(x.id || rid()).replace(/[^a-z0-9_]/gi, '').slice(0, 20) || rid(), name, sql, dir: low ? 'low' : 'high', warn: w, crit: c2, unit: String(x.unit || '').slice(0, 10), everySec: Math.round(every), enabled: x.enabled !== false, dbs });
        }
        next.custom = out;
      }
    }
    if (b.hosts !== undefined) {
      if (!b.hosts || typeof b.hosts !== 'object' || Array.isArray(b.hosts)) errs.push('Host access: invalid data');
      else {
        const out = Object.assign({}, next.hosts || {}), known2 = new Set(deps.listDbs().map(d => String(d.id)));
        for (const [id, h] of Object.entries(b.hosts)) {
          if (!known2.has(String(id))) continue;
          if (h === null || (h && h.remove)) { delete out[id]; continue; }
          if (h && h.local) { const ll0 = String(h.listenerLog || '').trim(); if (ll0 && !LOGRE.test(ll0)) { errs.push(IS_WIN ? 'Host access: listener log path must look like D:\\app\\diag\\tnslsnr\\host\\listener\\trace\\listener.log (letters, digits, spaces and \\ / . _ - ( ) only)' : 'Host access: listener log path may only contain letters, digits, / . _ -'); continue; } const oh0 = String(h.oraHome || '').trim(); if (oh0 && (!/^\/[\w./-]{1,300}$/.test(oh0) || /\.\./.test(oh0))) { errs.push('Host access: Oracle / Grid home must be an absolute path with letters, digits and / . _ - only'); continue; } out[id] = { enabled: h.enabled !== false, local: true, host: '', port: 22, user: '', keyFile: '', listenerLog: ll0, oraHome: oh0, hostKey: '' }; continue; }
          const host = String((h && h.host) || '').trim(), user = String((h && h.user) || '').trim(), keyFile = String((h && h.keyFile) || '').trim(), port = h && h.port !== undefined && h.port !== '' ? Number(h.port) : 22, ll = String((h && h.listenerLog) || '').trim();
          if (!/^[A-Za-z0-9._-]{1,253}$/.test(host)) { errs.push('Host access: host name / IP address is not valid'); continue; }
          if (!/^[A-Za-z0-9._-]{1,32}$/.test(user)) { errs.push('Host access: OS user name is not valid'); continue; }
          if (!(Number.isInteger(port) && port >= 1 && port <= 65535)) { errs.push('Host access: port must be 1 - 65535'); continue; }
          if (keyFile.length > 300 || /[\r\n\0]/.test(keyFile)) { errs.push('Host access: private key file path is not valid'); continue; }
          const oldh = out[id] || {}, newPw = h && typeof h.password === 'string' ? h.password : '';
          if (newPw.length > 200 || /[\r\n\0]/.test(newPw)) { errs.push('Host access: password is not valid (max 200 characters, one line)'); continue; }
          const pw = newPw ? encPw(newPw) : (oldh.host === host && oldh.user === user ? (oldh.pw || '') : '');
          if (!keyFile && !pw) { errs.push('Host access: enter the password of the OS user'); continue; }
          const oh = String((h && h.oraHome) || '').trim(); if (oh && (!/^\/[\w./-]{1,300}$/.test(oh) || /\.\./.test(oh))) { errs.push('Host access: Oracle / Grid home must be an absolute path with letters, digits and / . _ - only'); continue; }
          if (ll && !/^[\w./-]{1,300}$/.test(ll)) { errs.push('Host access: listener log path may only contain letters, digits, / . _ -'); continue; }
          const old = out[id] || {}, hk = h.hostKey !== undefined ? String(h.hostKey) : (old.host === host && old.port === port ? old.hostKey : '');
          if (hk && !/^SHA256:[A-Za-z0-9+\/]{43}$/.test(hk)) { errs.push('Host access: server fingerprint is not valid - press Test again'); continue; }
          out[id] = { enabled: h.enabled !== false, host, port, user, keyFile, pw, listenerLog: ll, oraHome: oh, hostKey: hk || '' };
        }
        next.hosts = out;
      }
    }
    if (b.webhook && typeof b.webhook === 'object') {
      const w = b.webhook, out = Object.assign({ enabled: false, url: '', format: 'generic' }, next.webhook);
      if (w.format !== undefined) { if (['generic', 'slack', 'teams'].indexOf(w.format) < 0) errs.push('Webhook: choose Slack, Teams or Generic JSON'); else out.format = w.format; }
      if (w.remove) out.url = ''; else if (typeof w.url === 'string' && w.url.trim()) { if (!hookOk(w.url.trim())) errs.push('Webhook: the address must start with https:// (or http://) and have no user name or password in it'); else out.url = w.url.trim(); }
      if (w.enabled !== undefined) out.enabled = !!w.enabled;
      if (out.enabled && !out.url) errs.push('Webhook: enter the address first');
      next.webhook = out;
    }
    if (b.escalation && typeof b.escalation === 'object') {
      const e = b.escalation, out = Object.assign({}, next.escalation);
      if (e.afterMin !== undefined) { const v = Number(e.afterMin); if (!(v >= 0 && v <= 10080)) errs.push('Escalation minutes must be 0-10080'); else out.afterMin = Math.round(v); }
      if (e.emails !== undefined) {
        const list = String(e.emails).split(',').map(x => x.trim()).filter(Boolean);
        if (list.length > 10 || list.some(x => !/^[^\s@,;<>]+@[^\s@,;<>]+\.[^\s@,;<>]+$/.test(x))) errs.push('Escalation e-mail address is not valid'); else out.emails = list.join(', ');
      }
      if (out.afterMin > 0 && !out.emails) errs.push('Escalation needs at least one e-mail address');
      next.escalation = out;
    }
    return { errs, next };
  }

  // ── routes ─────────────────────────────────────────────────────────────────────────────────
  app.get('/api/alerts/agent/status', (req, res) => {
    const stalled = cfg.enabled && status.lastCycleAt && Date.now() - status.lastCycleAt > Math.max(180000, cfg.intervalSec * 3000);
    const open = Object.values(state.alerts).filter(a => a.status !== 'CLEARED');
    res.json({ ...status, rssMb: Math.round(process.memoryUsage().rss / 1048576), uptimeSec: Math.round(process.uptime()), hookOn: !!(cfg.webhook && cfg.webhook.enabled), agentHost: _hostInfo(), busy: cycleBusy, pid: process.pid, enabled: cfg.enabled, intervalSec: cfg.intervalSec, stalled: !!stalled, now: Date.now(),
      counts: { critical: open.filter(a => a.severity === 'CRITICAL').length, warning: open.filter(a => a.severity === 'WARNING').length, acknowledged: open.filter(a => a.status === 'ACK').length } });
  });
  app.get('/api/alerts/agent/config', (req, res) => res.json({ config: pubCfg(cfg), defaults: DEFAULT_CONFIG.checks, databases: deps.listDbs().map(d => ({ id: d.id, name: d.name })) }));
  app.post('/api/alerts/agent/config', (req, res) => {
    const { errs, next } = applyConfig(req.body);
    if (errs.length) return res.status(400).json({ ok: false, error: errs.join('; ') });
    cfg = next; try { writeJson(CFG_FILE, cfg); } catch (e) { return res.status(500).json({ ok: false, error: 'Could not save config: ' + e.message }); }
    closeUnmonitored(); schedule(2000); res.json({ ok: true, config: pubCfg(cfg) });
  });
  app.get('/api/alerts/list', (req, res) => {
    const all = Object.values(state.alerts); const st = String(req.query.state || 'active');
    let list = st === 'all' ? all : st === 'cleared' ? all.filter(a => a.status === 'CLEARED') : all.filter(a => a.status !== 'CLEARED');
    list.sort((a, b) => sevRank(b.severity) - sevRank(a.severity) || b.lastSeen - a.lastSeen);
    res.json({ alerts: list.slice(0, 500), total: list.length });
  });
  // trend of one metric (for the graph in the alert details); 'growth' alerts use the tablespace history
  // several graphs in one call, for any time range; when the range holds more points than `max`, each time bucket keeps its HIGHEST value so short spikes stay visible
  app.get('/api/alerts/trends', (req, res) => {
    const q = req.query || {}, dbId = String(q.dbId || '');
    if (!cfg.databases.map(String).includes(dbId)) return res.status(400).json({ ok: false, error: 'Database is not monitored' });
    const now = Date.now(); let to = Number(q.to) || now, from = Number(q.from) || to - 3600000;
    if (!isFinite(from) || !isFinite(to) || to <= from) return res.status(400).json({ ok: false, error: 'Invalid time range' });
    if (to - from > 8 * 86400000) from = to - 8 * 86400000;
    const maxPts = Math.min(1000, Math.max(60, Math.floor(Number(q.max)) || 480)), ch = cfgFor(dbId).checks || {}, series = {};
    const topObjs = (check, n, maxAge) => Object.keys(metrics).filter(k => k.startsWith(dbId + '|' + check + '|')).map(k => { const a = metrics[k], l = a && a[a.length - 1]; return { k: check + '|' + k.slice(dbId.length + check.length + 2), t: l ? l[0] : 0, v: l ? l[1] : 0 }; }).filter(x => x.t >= now - maxAge).sort((a, b) => b.v - a.v).slice(0, n).map(x => x.k);
    const wanted = String(q.keys || '').split(',').filter(Boolean).slice(0, 24);
    if (q.fs) wanted.push(...topObjs('fsUsed', 8, 3 * 86400000));                                // every filesystem of the server
    if (q.ts) wanted.push(...topObjs('tablespace', 6, 3 * 86400000));                            // the fullest tablespaces
    if (q.asm) wanted.push(...topObjs('asm', 16, 3 * 86400000));                                 // every ASM disk group (DATA1, DATA2, FRA ...), fullest first
    for (const key of wanted) {
      const i = key.indexOf('|'); if (i < 1) continue; const check = key.slice(0, i), object = key.slice(i + 1);
      let pts = (metrics[dbId + '|' + check + '|' + object] || []).filter(p => p[0] >= from && p[0] <= to), bucketMs = 0;
      if (pts.length > maxPts) { bucketMs = (to - from) / maxPts; const out = []; let bi = -1, best = null; for (const p of pts) { const b = Math.floor((p[0] - from) / bucketMs); if (b !== bi) { if (best) out.push(best); bi = b; best = p; } else if (p[1] > best[1]) best = p; } if (best) out.push(best); pts = out; }
      const th = ch[check] || {}; series[key] = { points: pts, warn: th.warn === undefined ? null : th.warn, crit: th.crit === undefined ? null : th.crit, bucketMs };
    }
    res.json({ ok: true, now, from, to, series });
  });
  app.get('/api/alerts/trend', (req, res) => {
    const q = req.query || {}, dbId = String(q.dbId || ''), check = String(q.check || '') === 'growth' ? 'tablespace' : String(q.check || ''), object = String(q.object || '');
    if (!cfg.databases.map(String).includes(dbId)) return res.status(400).json({ ok: false, error: 'Database is not monitored' });
    const cc = check.startsWith('custom:') ? (cfg.custom || []).find(x => 'custom:' + x.id === check) : null, pts = (metrics[dbId + '|' + check + '|' + object] || []).slice(-400), th = cc || (cfgFor(dbId).checks || {})[check] || {};
    res.json({ ok: true, points: pts, warn: th.warn === undefined ? null : th.warn, crit: th.crit === undefined ? null : th.crit, check });
  });
  // try an own check on one database before saving it: shows the first rows and the value the agent would read
  app.post('/api/alerts/custom/test', async (req, res) => {
    const b = req.body || {}, sql = String(b.sql || '').trim().replace(/;\s*$/, '');
    if (!deps.validateSql) return res.status(400).json({ ok: false, error: 'Own checks are not available on this server' });
    const verr = deps.validateSql(sql); if (verr) return res.status(400).json({ ok: false, error: verr });
    if (!/^\s*(select|with)\b/i.test(sql)) return res.status(400).json({ ok: false, error: 'The SQL must be a SELECT' });
    if (!deps.listDbs().some(d => String(d.id) === String(b.dbId))) return res.status(400).json({ ok: false, error: 'Choose a database to test on' });
    try {
      const rows = await gate(String(b.dbId), () => withTimeout(deps.runQuery(String(b.dbId), sql, { callTimeoutMs: QUERY_MS }), QUERY_MS + 5000, 'test'));
      res.json({ ok: true, rows: rows.slice(0, 5), count: rows.length, values: rows.slice(0, 5).map(r => custValue(r)) });
    } catch (e) { res.status(400).json({ ok: false, error: String(e && e.message || e).split('\n')[0] }); }
  });
  app.post('/api/alerts/webhook/test', async (req, res) => {
    const b = req.body || {}, url = (typeof b.url === 'string' && b.url.trim()) || (cfg.webhook && cfg.webhook.url) || '', fmt = ['generic', 'slack', 'teams'].indexOf(b.format) >= 0 ? b.format : ((cfg.webhook && cfg.webhook.format) || 'generic');
    if (!url) return res.status(400).json({ ok: false, error: 'Enter the webhook address first' });
    if (!hookOk(url)) return res.status(400).json({ ok: false, error: 'The address must start with https:// (or http://)' });
    try { await hookPost(url, hookBody(fmt, { id: 'test', dbName: 'Test', check: 'test', object: 'test', severity: 'WARNING', title: 'OraDeck Alert Agent test message', detail: '', status: 'OPEN', openedAt: Date.now() }, 'TEST')); res.json({ ok: true }); }
    catch (e) { res.status(400).json({ ok: false, error: String(e && e.message || e).split('\n')[0] }); }
  });
  app.post('/api/alerts/report/send-now', async (req, res) => {
    try { await sendReport(Date.now(), true); res.json({ ok: true }); } catch (e) { res.status(400).json({ ok: false, error: mailErr(e) }); }
  });
  // try the SSH login of a host before saving: shows the server fingerprint (it is remembered on save; a changed one is refused later) and which tools exist
  app.post('/api/alerts/host/test', async (req, res) => {
    if (!deps.hostRun) return res.status(400).json({ ok: false, error: 'OS access is not available on this server (ssh2 missing?)' });
    if (req.body && req.body.local) {
      try {
        const r = await withTimeout(deps.hostRun({ local: true }, IS_WIN ? "'OK'; (Get-CimInstance Win32_OperatingSystem).Caption; [Environment]::UserName; foreach ($c in 'Win32_LogicalDisk','Win32_Processor','Win32_PerfFormattedData_PerfOS_Memory') { if (Get-CimInstance $c -ErrorAction SilentlyContinue) { 'has:'+$c } else { 'missing:'+$c } }" : "echo OK; uname -sr; id -un; for c in df free vmstat ps stat; do command -v $c >/dev/null 2>&1 && echo has:$c || echo missing:$c; done"), 40000, 'local test');
        const lines = r.out.split(/\r?\n/).filter(Boolean);
        return res.json({ ok: lines[0] === 'OK', local: true, fp: '', system: lines[1] || '', user: lines[2] || '', missing: lines.filter(l => l.startsWith('missing:')).map(l => l.slice(8)) });
      } catch (e) { return res.status(400).json({ ok: false, error: String(e && e.message || e).split('\n')[0] }); }
    }
    const h = req.body || {}, host = String(h.host || '').trim(), user = String(h.user || '').trim(), keyFile = String(h.keyFile || '').trim(), port = h.port ? Number(h.port) : 22;
    const sv = (cfg.hosts || {})[String(h.dbId || '')] || {}, password = typeof h.password === 'string' && h.password ? h.password : (sv.pw && sv.host === host && sv.user === user ? decPw(sv.pw) : '');
    if (!/^[A-Za-z0-9._-]{1,253}$/.test(host) || !/^[A-Za-z0-9._-]{1,32}$/.test(user) || !(keyFile || password) || !(port >= 1 && port <= 65535)) return res.status(400).json({ ok: false, error: 'Fill server name, port, OS user and password first' });
    try {
      const r = await withTimeout(deps.hostRun({ host, port, user, keyFile, password, hostKey: String(h.hostKey || '') , trustAny: !h.hostKey }, "echo OK; uname -sr; id -un; for c in df free vmstat ps stat; do command -v $c >/dev/null 2>&1 && echo has:$c || echo missing:$c; done"), 40000, 'ssh test');
      const lines = r.out.split(/\r?\n/).filter(Boolean);
      res.json({ ok: lines[0] === 'OK', fp: r.fp, system: lines[1] || '', user: lines[2] || '', missing: lines.filter(l => l.startsWith('missing:')).map(l => l.slice(8)) });
    } catch (e) { res.status(400).json({ ok: false, error: String(e && e.message || e).split('\n')[0] }); }
  });
  app.post('/api/alerts/note', (req, res) => {
    const b = req.body || {}, a = hasOwn(state.alerts, String(b.id || '')) ? state.alerts[String(b.id)] : null, note = String(b.note || '').trim();
    if (!a) return res.status(404).json({ ok: false, error: 'Alert not found' });
    if (!note) return res.status(400).json({ ok: false, error: 'Note is empty' });
    hist(a, 'NOTE', String(b.by || 'dashboard user').slice(0, 60), note.slice(0, 500)); save(); res.json({ ok: true, alert: a });
  });
  app.post('/api/alerts/ack', (req, res) => {
    const ackId = String((req.body || {}).id || ''), a = hasOwn(state.alerts, ackId) ? state.alerts[ackId] : null;
    if (!a) return res.status(404).json({ ok: false, error: 'Alert not found' });
    if (a.status === 'CLEARED') return res.status(400).json({ ok: false, error: 'Alert is already cleared' });
    a.status = 'ACK'; a.ackAt = Date.now(); a.ackBy = String((req.body || {}).by || 'dashboard user').slice(0, 60); hist(a, 'ACKNOWLEDGED', a.ackBy, String((req.body || {}).note || ''), a.ackAt); save(); res.json({ ok: true, alert: a });
  });
  // manual housekeeping: close open alerts / delete cleared history, only for the databases the caller sends (dbIds), optionally by id list or date range
  const _rangeOf = b => { const f = b.from === undefined || b.from === null || b.from === '' ? null : Number(b.from), t = b.to === undefined || b.to === null || b.to === '' ? null : Number(b.to); return { f: isFinite(f) ? f : null, t: isFinite(t) ? t : null }; };
  const _pick = (b, wanted, tsOf) => {
    const dbs = new Set((Array.isArray(b.dbIds) ? b.dbIds : []).map(String)); if (!dbs.size) return null;
    const ids = Array.isArray(b.ids) && b.ids.length ? new Set(b.ids.map(String)) : null, { f, t } = _rangeOf(b);
    return Object.values(state.alerts).filter(a => wanted(a) && dbs.has(String(a.dbId)) && (!ids || ids.has(a.id)) && (f === null || tsOf(a) >= f) && (t === null || tsOf(a) <= t));
  };
  app.post('/api/alerts/clear', (req, res) => {
    const b = req.body || {}, list = _pick(b, a => a.status !== 'CLEARED', a => a.openedAt);
    if (!list) return res.status(400).json({ ok: false, error: 'No database given' });
    const now = Date.now(), by = String(b.by || 'dashboard user').slice(0, 60);
    list.forEach(a => { a.status = 'CLEARED'; a.clearedAt = now; a.manual = true; a.clearedBy = by; hist(a, 'CLEARED', by, 'Cleared manually', now); });
    if (list.length) save(); res.json({ ok: true, cleared: list.length });
  });
  app.post('/api/alerts/delete-cleared', (req, res) => {
    const b = req.body || {}, list = _pick(b, a => a.status === 'CLEARED', a => a.clearedAt || a.openedAt);
    if (!list) return res.status(400).json({ ok: false, error: 'No database given' });
    list.forEach(a => { delete state.alerts[a.id]; });
    if (list.length) save(); res.json({ ok: true, deleted: list.length });
  });
  app.post('/api/alerts/mute', (req, res) => {
    const { dbId, minutes } = req.body || {}; const m = Number(minutes);
    if (!cfg.databases.includes(String(dbId))) return res.status(400).json({ ok: false, error: 'Database is not monitored' });
    if (!(m >= 0 && m <= 7 * 1440)) return res.status(400).json({ ok: false, error: 'Minutes must be 0-10080 (0 ends maintenance)' });
    if (m === 0) delete cfg.muted[dbId]; else cfg.muted[dbId] = Date.now() + m * 60000;
    // show it in the panel at once (the checks themselves pick it up in the next round)
    try { const pd = status.perDb[dbId], nm = (pd && pd.name) || String(dbId); if (m > 0) status.perDb[dbId] = { state: 'muted', until: cfg.muted[dbId], name: nm, at: Date.now() }; else if (pd && pd.state === 'muted') delete status.perDb[dbId]; } catch (e) {}
    try { writeJson(CFG_FILE, cfg); } catch (e) {} res.json({ ok: true, until: cfg.muted[dbId] || null });
  });
  // starts a check round and answers at once (a round can take a minute); the page watches `busy` / `lastCycleAt` in the status
  app.post('/api/alerts/agent/run-now', (req, res) => {
    const want = req.body && req.body.dbId !== undefined && req.body.dbId !== null && req.body.dbId !== '' ? String(req.body.dbId) : '';
    if (want && !cfg.databases.map(String).includes(want)) return res.status(400).json({ ok: false, error: 'This database is not monitored by the agent. Tick it, press Save, then run the check.' });
    if (cycleBusy) return res.json({ ok: true, busy: true });
    cycle(want || undefined).catch(e => log('run-now failed:', e && e.message));
    res.json({ ok: true, started: true, dbId: want || null });
  });
  app.post('/api/alerts/agent/test-email', async (req, res) => {
    const to = String((req.body || {}).to || cfg.emails || '').trim();
    if (!to) return res.status(400).json({ ok: false, error: 'No e-mail address configured' });
    try { await withTimeout(deps.sendMail(to, '[OraDeck] Test alert', mailHtml([{ event: 'TEST', severity: 'WARNING', dbName: 'OraDeck', title: 'This is a test alert', detail: 'If you can read this, e-mail alerts work.', at: Date.now() }])), MAIL_MS, 'send mail'); res.json({ ok: true }); }
    catch (e) { res.status(500).json({ ok: false, error: mailErr(e) }); }
  });

  schedule(15000);
  log('started - interval', cfg.intervalSec + 's, databases:', cfg.databases.join(',') || '(none selected)');
  return { cycle, _state: () => state, _cfg: () => cfg, _status: status };
};
module.exports.evaluate = evaluate;
module.exports.applyFindings = applyFindings;
module.exports.DEFAULT_CONFIG = DEFAULT_CONFIG;
module.exports.forecastDays = forecastDays;
module.exports.lagSeconds = lagSeconds;
module.exports.escalate = escalate;
module.exports.evaluateHost = evaluateHost;
module.exports.parseHost = parseHost;
module.exports.hostScript = hostScript;
module.exports.activeBlackout = activeBlackout;
module.exports.custValue = custValue;
module.exports.SQL = SQL;

return module.exports;
})();

// ── 2. HELPERS COPIED UNCHANGED FROM server.js (so the agent behaves exactly like the dashboard did) ─────────────────
let oracledb = null;          // loaded only when the agent runs on its own (inside server.js the dashboard has it already)
let _nodemailer = null;       // loaded on first mail

function parseCreds(rawUser, rawPassword) {
  const u = (rawUser || '').trim();
  let username = u;
  let privilege;

  const upper = u.toUpperCase();
  if (/\bAS\s+SYSDBA\b/.test(upper)) {
    username  = u.replace(/\s+AS\s+SYSDBA/gi, '').trim();
    privilege = oracledb.SYSDBA;
  } else if (/\bAS\s+SYSOPER\b/.test(upper)) {
    username  = u.replace(/\s+AS\s+SYSOPER/gi, '').trim();
    privilege = oracledb.SYSOPER;
  } else if (/\bAS\s+SYSBACKUP\b/.test(upper)) {
    username  = u.replace(/\s+AS\s+SYSBACKUP/gi, '').trim();
    privilege = oracledb.SYSBACKUP;
  } else if (upper === 'SYS') {
    // bare "SYS" with no qualifier — default to SYSDBA
    privilege = oracledb.SYSDBA;
  }

  const creds = { user: username, password: rawPassword };
  if (privilege !== undefined) creds.privilege = privilege;
  return creds;
}

const DANGEROUS_SQL = /^\s*(DROP|TRUNCATE|DELETE|UPDATE|INSERT|MERGE|CREATE|ALTER|GRANT|REVOKE|EXECUTE|EXEC|BEGIN\s|DECLARE|CALL|RENAME|COMMENT\s+ON|AUDIT|NOAUDIT|PURGE|FLASHBACK|ADMINISTER)\b/i;

// Things that must never run, even INSIDE a SELECT: package calls that sleep, lock, open network/file access or start jobs,
// and row locks (SELECT ... FOR UPDATE). Checked on the scanned statement (strings blanked), so a LIKE '%FOR UPDATE%' filter is fine.
const SIDE_EFFECT_SQL = /\b(DBMS_LOCK|DBMS_SESSION|DBMS_SCHEDULER|DBMS_JOB|DBMS_PIPE|DBMS_ALERT|DBMS_AQ|DBMS_AQADM|DBMS_JAVA|DBMS_SQL|DBMS_XMLQUERY|DBMS_XMLSAVE|DBMS_FILE_TRANSFER|DBMS_RESOURCE_MANAGER|DBMS_REDEFINITION|DBMS_DATAPUMP|DBMS_SYSTEM|DBMS_SPACE_ADMIN|DBMS_WORKLOAD_REPLAY|DBMS_WORKLOAD_CAPTURE|DBMS_FLASHBACK|DBMS_ROWID|UTL_HTTP|UTL_TCP|UTL_SMTP|UTL_MAIL|UTL_INADDR|UTL_URL|HTTPURITYPE|DBMS_STATS\s*\.\s*(GATHER|DELETE|SET|IMPORT|EXPORT|PUBLISH|PURGE|ALTER|CREATE|DROP|RESTORE|LOCK|UNLOCK|RESET|COPY|MERGE|FLUSH)\w*)\b|\bFOR\s+UPDATE\b/i;
const QUERY_MAX_ROWS = Math.max(1000, parseInt(process.env.ORADECK_QUERY_MAX_ROWS, 10) || 50000);

// opts.ai = true: the statement was written by the AI agent -> only ONE SELECT / WITH statement (or EXPLAIN PLAN FOR) is accepted, nothing else.
// Comments removed and string literals blanked ('' / q'[..]'), quoted identifiers un-quoted - done by SCANNING (a '--' inside a string is NOT a comment),
// so nothing can hide behind a comment marker or a quote.
function _sqlStrip(sql) {
  let out = '', i = 0; const n = sql.length;
  while (i < n) {
    const c = sql[i], d = sql[i + 1];
    if (c === '-' && d === '-') { while (i < n && sql[i] !== '\n') i++; out += ' '; continue; }
    if (c === '/' && d === '*') { const e = sql.indexOf('*/', i + 2); i = e < 0 ? n : e + 2; out += ' '; continue; }
    if ((c === 'q' || c === 'Q') && d === "'" && i + 2 < n && !/[\w$#]/.test(sql[i - 1] || ' ')) {
      const open = sql[i + 2], close = { '[': ']', '{': '}', '(': ')', '<': '>' }[open] || open;
      const e = sql.indexOf(close + "'", i + 3); i = e < 0 ? n : e + 2; out += "''"; continue;
    }
    if (c === "'") { i++; while (i < n) { if (sql[i] === "'") { if (sql[i + 1] === "'") { i += 2; continue; } break; } i++; } i++; out += "''"; continue; }
    if (c === '"') { const e = sql.indexOf('"', i + 1); const id = e < 0 ? sql.slice(i + 1) : sql.slice(i + 1, e); i = e < 0 ? n : e + 1; out += ' ' + id.replace(/[^\w$#.]/g, '_') + ' '; continue; }
    out += c; i++;
  }
  return out;
}

// opts.ai = true: the statement was written by the AI agent -> only ONE SELECT / WITH statement (or EXPLAIN PLAN FOR) is accepted, nothing else.
function validateReadOnlySQL(sql, opts) {
  if (!sql || typeof sql !== 'string') return 'SQL is required';
  if (sql.length > 50000) return 'SQL too long (max 50,000 chars)';
  const ai = !!(opts && opts.ai);
  if (ai && sql.length > 12000) return 'SQL too long for an AI request (max 12,000 chars)';
  const s = _sqlStrip(sql).trim();
  if (!s) return 'SQL is required';
  if (SIDE_EFFECT_SQL.test(s)) return 'Statement uses a function or clause that is not allowed in read-only mode (sleep/lock/network/file/job packages, FOR UPDATE)';
  if (/^\s*EXPLAIN\s+PLAN\s+(SET\s+STATEMENT_ID\s*=\s*''|FOR)\s/i.test(s)) return null;
  if (DANGEROUS_SQL.test(s)) {
    const match = s.match(/^\s*(\w+)/);
    return `Statement type '${match?.[1]||'unknown'}' is not allowed — only SELECT/WITH queries are permitted`;
  }
  if (ai) {
    if (!/^\s*\(*\s*(SELECT|WITH)\b/i.test(s)) return 'The AI agent may only run SELECT / WITH statements';
    if (/;\s*\S/.test(s)) return 'Only one statement is allowed';
  }
  return null;
}

// ── Auto-detect SMTP settings from email domain ───────────────────────────
function _detectSmtpConfig(emailAddress) {
  const domain = (emailAddress || '').split('@')[1]?.toLowerCase().trim() || '';

  // ── Gmail ──────────────────────────────────────────────────────────────
  if (domain === 'gmail.com' || domain === 'googlemail.com') {
    return { host: 'smtp.gmail.com', port: 587, secure: false, label: 'Gmail' };
  }

  // ── Google Workspace (company domain using Google) ─────────────────────
  // Note: Google Workspace uses the same smtp.gmail.com endpoint
  // You can force this by setting SMTP_HOST=smtp.gmail.com in .env

  // ── Microsoft Outlook / Hotmail / Live ────────────────────────────────
  if (['outlook.com','hotmail.com','live.com','msn.com','outlook.in'].includes(domain)) {
    return { host: 'smtp-mail.outlook.com', port: 587, secure: false, label: 'Outlook' };
  }

  // ── Microsoft 365 / Office 365 (company domains on MS) ────────────────
  if (domain.endsWith('.onmicrosoft.com')) {
    return { host: 'smtp.office365.com', port: 587, secure: false, label: 'Office365' };
  }

  // ── Yahoo Mail ─────────────────────────────────────────────────────────
  if (domain.startsWith('yahoo.')) {
    return { host: 'smtp.mail.yahoo.com', port: 587, secure: false, label: 'Yahoo' };
  }

  // ── iCloud / Apple Mail ────────────────────────────────────────────────
  if (domain === 'icloud.com' || domain === 'me.com' || domain === 'mac.com') {
    return { host: 'smtp.mail.me.com', port: 587, secure: false, label: 'iCloud' };
  }

  // ── Zoho Mail (popular for company domains) ────────────────────────────
  if (domain === 'zoho.com' || domain === 'zohomail.com') {
    return { host: 'smtp.zoho.com', port: 587, secure: false, label: 'Zoho' };
  }

  // ── Company / Corporate domain — try smtp.<domain> as standard convention
  return { host: `smtp.${domain}`, port: 587, secure: false, label: `Company (${domain})`, fallbackHost: `mail.${domain}` };
}

// ── Gmail HTTPS API sender (bypasses all firewall/SMTP port blocks) ──────────
// Uses Gmail's REST API over port 443 (HTTPS) — works even when ports 587/465
// are blocked by corporate firewalls. Requires an App Password just like SMTP.
async function _sendViaGmailApi(smtpUser, smtpPass, mailOptions) {
  const https = require('https');

  // Build RFC 2822 raw message
  const toAddr  = Array.isArray(mailOptions.to) ? mailOptions.to.join(', ') : mailOptions.to;
  const ccAddr  = mailOptions.cc ? (Array.isArray(mailOptions.cc) ? mailOptions.cc.join(', ') : mailOptions.cc) : '';
  const subject = mailOptions.subject || '';
  const boundary = `boundary_${Date.now()}`;

  const rawLines = [
    `From: ${mailOptions.from}`,
    `To: ${toAddr}`,
    ...(ccAddr ? [`Cc: ${ccAddr}`] : []),
    `Subject: ${subject}`,
    `MIME-Version: 1.0`,
    `Content-Type: multipart/alternative; boundary="${boundary}"`,
    ``,
    `--${boundary}`,
    `Content-Type: text/plain; charset="UTF-8"`,
    ``,
    mailOptions.text || 'Please open this email in an HTML-capable client.',
    ``,
    `--${boundary}`,
    `Content-Type: text/html; charset="UTF-8"`,
    ``,
    mailOptions.html || '',
    ``,
    `--${boundary}--`,
  ];
  const raw = Buffer.from(rawLines.join('\r\n')).toString('base64')
    .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

  // Gmail API endpoint — uses Basic Auth with App Password
  // This goes over HTTPS port 443, which is never blocked
  const body = JSON.stringify({ raw });
  const auth  = Buffer.from(`${smtpUser}:${smtpPass}`).toString('base64');

  return new Promise((resolve, reject) => {
    const req = https.request({
      hostname: 'gmail.googleapis.com',
      path:     '/gmail/v1/users/me/messages/send',
      method:   'POST',
      headers: {
        'Authorization': `Basic ${auth}`,
        'Content-Type':  'application/json',
        'Content-Length': Buffer.byteLength(body),
      },
    }, (res) => {
      let data = '';
      res.on('data', chunk => data += chunk);
      res.on('end', () => {
        if (res.statusCode === 200 || res.statusCode === 201) {
          resolve({ messageId: JSON.parse(data).id || 'sent', accepted: [toAddr] });
        } else {
          reject(new Error(`Gmail API ${res.statusCode}: ${data}`));
        }
      });
    });
    req.on('error', reject);
    req.write(body);
    req.end();
  });
}

// ── Build final SMTP config (env vars override auto-detection) ─────────────
function _buildSmtpConfig(emailUser) {
  const auto   = _detectSmtpConfig(emailUser);
  const host   = process.env.SMTP_HOST  || auto.host;
  const port   = parseInt(process.env.SMTP_PORT  || String(auto.port));
  const secure = process.env.SMTP_SECURE === 'true' ? true : (port === 465);
  console.log(`[email] SMTP provider detected: ${auto.label} → ${host}:${port} (secure=${secure})`);

  // No password + SMTP_HOST set = internal mail relay that accepts mail without a login (common in company networks).
  const auth = process.env.SMTP_PASS ? { user: emailUser, pass: process.env.SMTP_PASS } : undefined;
  const tls  = { rejectUnauthorized: false };

  // Build candidate list — try all host/port combos in order.
  // CRITICAL FIX: port 465 MUST use secure:true (implicit SSL), 587 uses secure:false (STARTTLS)
  let candidates;
  if (process.env.SMTP_HOST) {
    candidates = [];
    // FIX: SMTP_PORT / SMTP_SECURE from .env used to be ignored here - only 587/465/25 were ever tried.
    if (process.env.SMTP_PORT) candidates.push({ host, port, secure, auth, tls });
    candidates.push(
      { host, port: 587, secure: false, auth, tls },  // STARTTLS
      { host, port: 465, secure: true,  auth, tls },  // SSL — secure MUST be true for 465
      { host, port: 25,  secure: false, auth, tls },  // plain
    );
  } else {
    const hosts = [auto.host];
    if (auto.fallbackHost && auto.fallbackHost !== auto.host) hosts.push(auto.fallbackHost);
    candidates = [];
    for (const h of hosts) {
      candidates.push({ host: h, port: 587, secure: false, auth, tls }); // STARTTLS
      candidates.push({ host: h, port: 465, secure: true,  auth, tls }); // SSL (secure=true!)
      candidates.push({ host: h, port: 25,  secure: false, auth, tls }); // plain last resort
    }
  }

  // remove duplicates (same host:port) and drop an undefined auth so nodemailer does not try to log in
  const seen = new Set();
  candidates = candidates.filter(c => { const k = c.host + ':' + c.port; if (seen.has(k)) return false; seen.add(k); return true; })
                         .map(c => { if (!c.auth) { const { auth: _a, ...rest } = c; return rest; } return c; });
  return { candidates, _label: auto.label, _isGmail: host === 'smtp.gmail.com' };
}

// Quick TCP test: can THIS server open a connection to host:port at all? (answers in <= 4 s, tells WHY it cannot)
function _tcpProbe(host, port, ms = 4000) {
  return new Promise(resolve => {
    const net = require('net'); let done = false;
    const s = net.connect({ host, port });
    const fin = (ok, why) => { if (done) return; done = true; try { s.destroy(); } catch (_) {} resolve({ ok, why }); };
    s.setTimeout(ms);
    s.on('connect', () => fin(true, 'open'));
    s.on('timeout', () => fin(false, 'no reply (a firewall is dropping it)'));
    s.on('error', e => fin(false, e.code === 'ENOTFOUND' ? 'host name not found (check SMTP_HOST)' : e.code === 'ECONNREFUSED' ? 'refused (nothing listens there)' : (e.code || e.message)));
  });
}

// ── Try sending: probe every host:port first (4 s), then send only through ports that really open ─────
// FIX: this used to try every port one after the other with verify() + sendMail() (10 s + 10 s each).  With 3-6 candidates
// that is more than the 60 s the Alert Agent waits, so it gave up with a generic "did not answer" and the real reason
// (which port is blocked) never reached the screen.  The old Gmail-HTTPS fallback was removed: Gmail's REST API does not
// accept an App Password (it needs OAuth), so it could never succeed.
async function _sendWithFallback(cfg, mailOptions) {
  const { candidates } = cfg;
  const t0 = Date.now(), BUDGET = 40000;

  const probes = await Promise.all(candidates.map(c => _tcpProbe(c.host, c.port)));
  const open = candidates.filter((c, i) => probes[i].ok);
  console.log('[email] reachability: ' + candidates.map((c, i) => `${c.host}:${c.port}=${probes[i].ok ? 'open' : probes[i].why}`).join(' | '));
  if (!open.length) {
    throw new Error('This server cannot reach the mail server - ' + candidates.map((c, i) => `${c.host}:${c.port} ${probes[i].why}`).join('; ') +
                    '. Ask IT to allow outbound SMTP from this server, or set SMTP_HOST / SMTP_PORT in .env to your mail relay.');
  }

  let lastErr;
  for (const smtpCfg of open) {
    if (Date.now() - t0 > BUDGET) break;
    let transporter;
    try {
      console.log(`[email] Trying SMTP ${smtpCfg.host}:${smtpCfg.port} secure=${smtpCfg.secure}${smtpCfg.auth ? '' : ' (no login)'} …`);
      transporter = _nodemailer.createTransport({ ...smtpCfg, connectionTimeout: 8000, greetingTimeout: 8000, socketTimeout: 20000 });
      const info = await transporter.sendMail(mailOptions);
      console.log(`[email] ✓ Sent via SMTP ${smtpCfg.host}:${smtpCfg.port}`);
      return info;
    } catch (err) {
      console.warn(`[email] ✗ SMTP ${smtpCfg.host}:${smtpCfg.port} — ${err.message}`);
      lastErr = err;
      // wrong user / password: other ports will say the same thing
      if (/535|Invalid login|5\.7\.8|Username and Password|BadCredentials|AUTH/i.test(err.message)) {
        console.error('[email] Login rejected - stopping SMTP attempts. For Gmail use a 16-character App Password (not the normal password).');
        throw new Error('Mail server rejected the login (' + String(err.message).split('\n')[0].slice(0, 160) + '). Check SMTP_USER / SMTP_PASS in .env (Gmail needs an App Password).');
      }
    } finally {
      try { transporter && transporter.close(); } catch (_) {}
    }
  }
  throw lastErr || new Error('Mail could not be sent through any open port within ' + Math.round(BUDGET / 1000) + ' s');
}

let _ssh2Client;
function _getSsh2() {
  if (_ssh2Client) return _ssh2Client;
  try {
    _ssh2Client = require('ssh2').Client;
    return _ssh2Client;
  } catch (_) {
    return null;
  }
}


function _hostRun(h, script) {
  if (h && h.local) {      // the agent runs on the database server itself: no SSH, just run the same read-only script here
    return new Promise((resolve, reject) => {
      if (process.platform === 'win32') {       // the agent runs on a Windows database server: the same read-only readings with PowerShell
        const b64 = Buffer.from('$ProgressPreference=\'SilentlyContinue\'\n' + script, 'utf16le').toString('base64');
        return require('child_process').execFile('powershell.exe', ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', b64], { timeout: 60000, maxBuffer: 400000, windowsHide: true }, (err, stdout) => {
          if (err && !stdout) return reject(new Error('Local PowerShell failed: ' + String(err.message).split('\n')[0]));
          resolve({ out: String(stdout || ''), fp: '' });
        });
      }
      require('child_process').execFile('/bin/sh', ['-c', script], { timeout: 60000, maxBuffer: 400000, env: Object.assign({}, process.env, { LC_ALL: 'C' }) }, (err, stdout) => {
        if (err && !stdout) return reject(new Error('Local command failed: ' + String(err.message).split('\n')[0]));
        resolve({ out: String(stdout || ''), fp: '' });
      });
    });
  }
  return new Promise((resolve, reject) => {
    const SSH2 = _getSsh2(); if (!SSH2) return reject(new Error('ssh2 package not installed. Run: npm install ssh2'));
    let key; if (h.keyFile) { try { key = fs.readFileSync(h.keyFile); } catch (e) { return reject(new Error('Cannot read the private key file ' + h.keyFile + ' (path on the machine where the agent runs)')); } }
    if (!key && !h.password) return reject(new Error('No password or key file is set for this server'));
    const conn = new SSH2(); let done = false, fp = '', mismatch = false;
    const finish = (err, val) => { if (done) return; done = true; clearTimeout(timer); try { conn.end(); } catch (_) {} err ? reject(err) : resolve(val); };
    const timer = setTimeout(() => finish(new Error('SSH timed out')), 30000);
    conn.on('ready', () => { conn.exec(script, (err, stream) => { if (err) return finish(err); let out = ''; stream.on('data', d => { if (out.length < 400000) out += d; }); stream.stderr.on('data', () => {}); stream.on('close', () => finish(null, { out, fp })); }); });
    conn.on('error', e => finish(new Error(mismatch ? 'The fingerprint of the server changed (' + fp + ') - it does not match the saved one. If the server was re-installed, open Host access, press Test and Save again; otherwise this may be an attack.' : 'SSH: ' + (e.level === 'client-authentication' ? 'login failed (wrong user or key)' : e.message))));
    try {
      if (h.password) conn.on('keyboard-interactive', (n, i, l, prompts, done) => done(prompts.map(() => h.password)));
      conn.connect({ host: h.host, port: h.port || 22, username: h.user, privateKey: key, password: h.password || undefined, tryKeyboard: !!h.password, readyTimeout: 15000, hostHash: 'sha256',
        hostVerifier: hex => { fp = 'SHA256:' + Buffer.from(hex, 'hex').toString('base64').replace(/=+$/, ''); if (h.trustAny) return true; if (!h.hostKey) { mismatch = false; return false; } if (fp !== h.hostKey) { mismatch = true; return false; } return true; } });
    } catch (e) { finish(e); }
  });
}

async function _alertSendMail(to, subject, html) {
  if (!_nodemailer) { try { _nodemailer = require('nodemailer'); } catch (e) { /* message below */ } }
  if (!_nodemailer || typeof _nodemailer.createTransport !== 'function') throw new Error('nodemailer not installed. Run: npm install nodemailer');
  const smtpUser = process.env.SMTP_USER || '', smtpPass = process.env.SMTP_PASS || '';
  if (!smtpUser || (!smtpPass && !process.env.SMTP_HOST)) throw new Error('SMTP_USER / SMTP_PASS not set in .env (or set SMTP_HOST for a relay that needs no login)');
  const cfg = _buildSmtpConfig(smtpUser);
  const recipients = String(to).split(',').map(e => e.trim()).filter(Boolean).join(', ');
  return _sendWithFallback(cfg, { from: `"Oracle DBA Tool" <${process.env.SMTP_FROM || smtpUser}>`, to: recipients, subject, html, text: 'OraDeck alert - please open this mail in an HTML-capable client.' });
}

// ── 3. ENCRYPTED CREDENTIALS  (same scheme as the dashboard: AES-256-GCM, 'enc:v1:', the entry id is authenticated too) ─────────────
const PW_PREFIX = 'enc:v1:';
const BASE_DIR = __dirname;
const KEY_FILE = process.env.ORADECK_KEY_FILE || path.join(BASE_DIR, '.oracle_db_registry.key');           // same file as the dashboard when both sit in one folder
const OWN_DB_FILE = process.env.AGENT_DB_FILE || path.join(BASE_DIR, '.alert_agent_databases.json');       // databases added with  --add-db  (this agent only)
const DASH_DB_FILE = process.env.ORADECK_REGISTRY_FILE || path.join(BASE_DIR, '.oracle_db_registry.json');  // the dashboard's list (read only), when it is on this machine
let _pwKey = null;
const _sleepSync = ms => { try { Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms); } catch (_) {} };
function _registryKey() {
  if (_pwKey) return _pwKey;
  const env = String(process.env.ORADECK_SECRET_KEY || '');
  if (env) {
    if (env.length < 16) throw new Error('ORADECK_SECRET_KEY is too short (use at least 16 characters, best 32+ random)');
    return (_pwKey = crypto.scryptSync(env, 'oradeck-db-registry-v1', 32));
  }
  const rd = () => { try { return fs.readFileSync(KEY_FILE, 'utf8').trim(); } catch (e) { if (e.code === 'ENOENT') return null; throw e; } };
  let hex = rd();
  if (hex === null) {                                                   // first use: create the key; 'wx' = never overwrite an existing key
    try { fs.writeFileSync(KEY_FILE, crypto.randomBytes(32).toString('hex'), { mode: 0o600, flag: 'wx' }); }
    catch (e) { if (e.code !== 'EEXIST') throw e; }
    hex = rd();
  }
  for (let i = 0; i < 6 && !/^[0-9a-f]{64}$/i.test(hex || ''); i++) { _sleepSync(100); hex = rd(); }
  if (!/^[0-9a-f]{64}$/i.test(hex || '')) throw new Error('the key file ' + KEY_FILE + ' is damaged - restore it from your backup (a new key could not read the saved passwords)');
  return (_pwKey = Buffer.from(hex, 'hex'));
}
function _pwEncrypt(plain, id) {
  const iv = crypto.randomBytes(12), c = crypto.createCipheriv('aes-256-gcm', _registryKey(), iv);
  c.setAAD(Buffer.from(String(id)));
  const d = Buffer.concat([c.update(String(plain), 'utf8'), c.final()]);
  return PW_PREFIX + iv.toString('hex') + ':' + c.getAuthTag().toString('hex') + ':' + d.toString('hex');
}
function _pwDecrypt(text, id) {                                          // throws when the key is wrong or the text was changed
  const [iv, tag, d] = String(text).slice(PW_PREFIX.length).split(':');
  const c = crypto.createDecipheriv('aes-256-gcm', _registryKey(), Buffer.from(iv, 'hex'));
  c.setAAD(Buffer.from(String(id))); c.setAuthTag(Buffer.from(tag, 'hex'));
  return Buffer.concat([c.update(Buffer.from(d, 'hex')), c.final()]).toString('utf8');
}
// file content -> entries with the password in plain text IN MEMORY only
function _registryRead(data) {
  const out = { entries: [], legacy: 0, failed: [] };
  for (const db of (data && data.databases) || []) {
    if (!db || !db.id || db.id === 'default') continue;
    const e = { ...db };
    if (typeof e.password === 'string' && e.password.startsWith(PW_PREFIX)) {
      try { e.password = _pwDecrypt(db.password, db.id); } catch (_) { out.failed.push(e.name || e.id); e.password = ''; }
    } else if (e.password) out.legacy++;
    out.entries.push(e);
  }
  return out;
}
function _ownDbRead() {
  try { if (!fs.existsSync(OWN_DB_FILE)) return { entries: [], legacy: 0, failed: [] }; return _registryRead(JSON.parse(fs.readFileSync(OWN_DB_FILE, 'utf8'))); }
  catch (e) { throw new Error('cannot read ' + OWN_DB_FILE + ': ' + e.message); }
}
function _ownDbWrite(entries) {                                          // entries carry the plain password (memory); the file never does
  const enc = entries.map(db => { const o = { ...db }; if (o.password) o.password = _pwEncrypt(o.password, o.id); return o; });
  const text = JSON.stringify({ databases: enc }, null, 2);
  const chk = _registryRead(JSON.parse(text)), byId = new Map(entries.map(d => [d.id, d]));
  if (chk.legacy) throw new Error('internal check: a password would have been written as plain text');
  for (const e of chk.entries) { const m = byId.get(e.id); if (m && m.password && m.password !== e.password) throw new Error('internal check: password of "' + (m.name || m.id) + '" did not round-trip'); }
  const tmp = OWN_DB_FILE + '.tmp-' + process.pid;
  fs.writeFileSync(tmp, text, { mode: 0o600 });
  for (let i = 0; ; i++) {                                               // atomic replace (retry: on Windows another process may be reading the file)
    try { fs.renameSync(tmp, OWN_DB_FILE); break; }
    catch (e) { if (i >= 4) { try { fs.unlinkSync(tmp); } catch (_) {} throw e; } _sleepSync(150); }
  }
}
// .env: every value written as  enc:v1:...  is decrypted into memory at start-up (the file keeps the encrypted text)
function _decryptEnvSecrets() {
  let n = 0; const bad = [];
  for (const [k, v] of Object.entries(process.env)) {
    if (typeof v !== 'string' || !v.startsWith(PW_PREFIX)) continue;
    try { process.env[k] = _pwDecrypt(v, 'env:' + k); n++; } catch (_) { process.env[k] = ''; bad.push(k); }   // never use the encrypted text itself as a password
  }
  if (n) console.log('[secrets] ' + n + ' encrypted value(s) from .env decrypted into memory');
  if (bad.length) console.error('[secrets] ✗ cannot decrypt ' + bad.join(', ') + ' from .env - wrong/missing key (ORADECK_SECRET_KEY or ' + path.basename(KEY_FILE) + '). Those settings are EMPTY until the key is restored.');
}
const _ENV_SECRET_RX = /^(ORACLE_PASSWORD|SMTP_PASS|AGENT_TOKEN|HEARTBEAT_URL|[A-Z0-9_]*(_PASSWORD|_PASS|_SECRET|_TOKEN|_API_KEY|_APIKEY))$/i;
function _encryptEnvFile(file) {
  const raw = fs.readFileSync(file, 'utf8'), eol = raw.includes('\r\n') ? '\r\n' : '\n', lines = raw.split(/\r?\n/), out = [], done = [], skipped = [];
  for (const line of lines) {
    const m = /^(\s*(?:export\s+)?)([A-Za-z_][A-Za-z0-9_]*)(\s*=\s*)(.*)$/.exec(line);
    if (!m || /^\s*#/.test(line) || m[2] === 'ORADECK_SECRET_KEY' || !_ENV_SECRET_RX.test(m[2])) { out.push(line); continue; }
    let v = m[4].trim(), quoted = false;
    if (v.length >= 2 && (v[0] === '"' || v[0] === "'") && v[v.length - 1] === v[0]) { quoted = v[0]; v = v.slice(1, -1); }
    if (!v || v.startsWith(PW_PREFIX)) { out.push(line); continue; }
    if ((!quoted && /\s#/.test(v)) || (quoted === '"' && /\\/.test(v))) { skipped.push(m[2] + ' (has a # comment or backslash - encrypt it by hand)'); out.push(line); continue; }
    out.push(m[1] + m[2] + m[3] + _pwEncrypt(v, 'env:' + m[2])); done.push([m[2], v]);
  }
  if (done.length) {
    const text = out.join(eol), back = new Map();
    for (const l of text.split(/\r?\n/)) { const mm = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(enc:v1:\S+)\s*$/.exec(l); if (mm) back.set(mm[1], mm[2]); }
    for (const [k, v] of done) if (_pwDecrypt(back.get(k) || '', 'env:' + k) !== v) throw new Error('verification failed for ' + k + ' - the file was NOT changed');
    let mode = 0o600; try { mode = fs.statSync(file).mode & 0o777; } catch (_) {}
    const tmp = file + '.tmp-' + process.pid; fs.writeFileSync(tmp, text, { mode }); fs.renameSync(tmp, file);
  }
  return { done: done.map(x => x[0]), skipped };
}
// minimal .env reader (no extra package); real environment variables always win
function _loadEnvFile() {
  const cands = [process.env.AGENT_ENV_FILE, path.resolve(process.cwd(), '.env'), path.join(BASE_DIR, '.env')].filter(Boolean);
  const file = cands.find(f => { try { return fs.statSync(f).isFile(); } catch (_) { return false; } });
  if (!file) return null;
  for (const line of fs.readFileSync(file, 'utf8').split(/\r?\n/)) {
    const m = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$/.exec(line);
    if (!m || /^\s*#/.test(line)) continue;
    let v = m[2].trim();
    if (v.length >= 2 && (v[0] === '"' || v[0] === "'") && v[v.length - 1] === v[0]) v = v.slice(1, -1); else v = v.replace(/\s+#.*$/, '');
    if (process.env[m[1]] === undefined) process.env[m[1]] = v;
  }
  return file;
}

// ── 4. THE LIST OF DATABASES THE AGENT WATCHES (own encrypted list + optional dashboard list + optional env default) ─────────────
const _targets = { map: new Map(), sig: '', warned: new Set() };
function _loadTargets() {
  const mt = f => { try { return fs.statSync(f).mtimeMs; } catch (_) { return 0; } };
  const useDash = process.env.AGENT_USE_DASHBOARD_DBS !== '0';
  const sig = [mt(OWN_DB_FILE), useDash ? mt(DASH_DB_FILE) : 0, process.env.ORACLE_CONNECT_STRING || '', process.env.ORACLE_USER || ''].join('|');
  if (sig === _targets.sig) return _targets.map;
  const map = new Map(), failed = [];
  if (process.env.ORACLE_CONNECT_STRING && process.env.ORACLE_USER && process.env.ORACLE_PASSWORD)
    map.set('default', { id: 'default', name: process.env.ORACLE_DB_NAME || 'Default', user: process.env.ORACLE_USER, password: process.env.ORACLE_PASSWORD, connectionString: process.env.ORACLE_CONNECT_STRING });
  try {
    if (useDash && mt(DASH_DB_FILE)) { const r = _registryRead(JSON.parse(fs.readFileSync(DASH_DB_FILE, 'utf8'))); r.entries.forEach(d => map.set(d.id, d)); failed.push(...r.failed); }
  } catch (e) { console.warn('[agent] cannot read the dashboard database list (' + DASH_DB_FILE + '):', e.message); }
  try { const r = _ownDbRead(); r.entries.forEach(d => map.set(d.id, d)); failed.push(...r.failed); } catch (e) { console.warn('[agent]', e.message); }
  const fk = failed.join(',');
  if (failed.length && !_targets.warned.has(fk)) { _targets.warned.add(fk); console.error('[agent] ✗ cannot decrypt the saved password of ' + failed.join(', ') + ' - the agent needs the SAME ORADECK_SECRET_KEY / ' + path.basename(KEY_FILE) + ' that encrypted it. Those databases are skipped until then.'); }
  _targets.map = map; _targets.sig = sig;
  return map;
}

// ── 5. ORACLE CONNECTIONS (small pool per database, read-only queries only) ──────────────────────────────────────────────
const _pools = new Map(), _poolPending = new Map();
const _poolKeyOf = db => db.id + '|' + db.connectionString + '|' + db.user + '|' + crypto.createHash('sha256').update(String(db.password || '')).digest('hex').slice(0, 16);
async function _getPool(db) {
  const key = _poolKeyOf(db), hit = _pools.get(key);
  if (hit) { hit.used = Date.now(); return hit.pool; }
  if (_poolPending.has(key)) return _poolPending.get(key);
  const p = (async () => {
    const creds = parseCreds(db.user, db.password);
    const pool = await oracledb.createPool({ user: creds.user, password: creds.password, connectionString: db.connectionString,
      ...(creds.privilege !== undefined ? { privilege: creds.privilege } : {}),
      poolMin: 0, poolMax: Math.max(2, Number(process.env.AGENT_POOL_MAX) || 5), poolIncrement: 1, poolTimeout: 60, queueTimeout: 60000 });
    _pools.set(key, { pool, id: db.id, used: Date.now() });
    return pool;
  })().finally(() => _poolPending.delete(key));
  _poolPending.set(key, p);
  return p;
}
function _prunePools() {                                                 // closes pools of removed databases / changed passwords
  const live = new Set(Array.from(_loadTargets().values()).map(_poolKeyOf));
  for (const [key, m] of [..._pools]) if (!live.has(key)) { _pools.delete(key); Promise.resolve(m.pool.close(5)).catch(() => {}); console.log('[agent] closed the connection pool of ' + m.id + ' (removed or changed)'); }
}
async function _runQuery(dbId, sql, o) {
  const db = _loadTargets().get(dbId);
  if (!db) throw new Error('Database not registered: ' + dbId);
  for (let attempt = 0; ; attempt++) {
    let conn;
    try {
      const pool = await _getPool(db);
      conn = await pool.getConnection();
      conn.callTimeout = (o && o.callTimeoutMs) || 30000;                // real database-side cancel: a stuck query never holds a connection
      const r = await conn.execute(sql, [], { outFormat: oracledb.OUT_FORMAT_OBJECT, autoCommit: false, maxRows: 1000, fetchTypeMap: new Map([[oracledb.CLOB, { type: oracledb.STRING }]]) });
      return await Promise.all((r.rows || []).map(async row => {
        const clean = {};
        for (const [k, v] of Object.entries(row)) {
          if (v && typeof v === 'object' && typeof v.getData === 'function') { try { clean[k] = await v.getData(); } catch (e) { clean[k] = ''; } }
          else if (Buffer.isBuffer(v)) clean[k] = v.toString('utf8');
          else if (v !== null && v !== undefined) clean[k] = v instanceof Date ? v.toISOString().replace('T', ' ').slice(0, 19) : v;
          else clean[k] = v;
        }
        return clean;
      }));
    } catch (e) {
      if (attempt < 2 && /NJS-064|NJS-065|connection pool is closing|pool.*(terminated|closed)/i.test((e && e.message) || '')) { await new Promise(r => setTimeout(r, 500 * (attempt + 1))); continue; }
      throw e;
    } finally { if (conn) { try { await conn.close(); } catch (_) {} } }
  }
}
// own checks (custom SQL) run on a timer, unattended: stricter than the SQL editor (same rules as the dashboard)
function _validateOwnCheckSql(sql) {
  const st = _sqlStrip(String(sql || '')).replace(/;\s*$/, '');
  if (/;/.test(st)) return 'Only ONE statement is allowed (remove the extra semicolon)';
  const pk = st.match(/\b(DBMS_\w+|UTL_\w+|HTTPURITYPE|SDO_\w+|CTX_\w+|APEX_\w+|WPG_\w+|SYS\.\w+\s*\()/gi);
  if (pk && pk.some(x => !/^(DBMS_UTILITY|DBMS_LOB)$/i.test(x))) return 'Own checks may read V$ / DBA_ / ALL_ views and tables only. They cannot call database packages (' + pk[0].trim() + ').';
  return validateReadOnlySQL(sql);
}
const _agentDeps = (extra) => Object.assign({
  listDbs: () => Array.from(_loadTargets().values()).map(d => ({ id: d.id, name: d.name, connStr: d.connectionString })),
  defaultDbIds: () => { const t = _loadTargets(), want = String(process.env.AGENT_DEFAULT_DBS || '').split(',').map(s => s.trim()).filter(x => t.has(x)); return want.length ? want : (t.size ? [t.keys().next().value] : []); },
  validateSql: _validateOwnCheckSql,
  runQuery: _runQuery,
  sendMail: _alertSendMail,
  hostRun: _hostRun,
}, extra || {});

// ── 6. COMMAND LINE (add / list / test / remove databases, encrypt .env) ────────────────────────────────────────────────────
function _ask(q, hidden) {
  const readline = require('readline');
  return new Promise(resolve => {
    const rl = readline.createInterface({ input: process.stdin, output: process.stdout, terminal: !!process.stdin.isTTY });
    rl.question(q, a => { rl.close(); if (hidden) process.stdout.write('\n'); resolve(a); });
    if (hidden && process.stdin.isTTY) rl._writeToOutput = () => {};      // typed characters are not echoed (the prompt was already printed)
  });
}
const _arg = (name) => { const i = process.argv.indexOf(name); return i > 0 && process.argv[i + 1] && !process.argv[i + 1].startsWith('--') ? process.argv[i + 1] : null; };
async function _cli() {
  const has = f => process.argv.includes(f);
  if (has('--help') || has('-h')) { console.log(fs.readFileSync(__filename, 'utf8').split('\n').slice(2, 33).map(l => l.replace(/^\/\/ ?/, '')).join('\n')); return true; }
  if (has('--gen-key')) { console.log(crypto.randomBytes(36).toString('base64url')); console.log('^ use this as ORADECK_SECRET_KEY (environment / service variable - NOT inside .env). Back it up.'); return true; }
  if (has('--encrypt-env')) {
    const a = _arg('--encrypt-env'), cands = [a, process.env.AGENT_ENV_FILE, path.resolve(process.cwd(), '.env'), path.join(BASE_DIR, '.env')].filter(Boolean), file = cands.find(f => fs.existsSync(f));
    if (!file) { console.error('No .env file found (looked in: ' + cands.join(', ') + ')'); process.exitCode = 1; return true; }
    const r = _encryptEnvFile(file);
    console.log('.env: ' + file); console.log(r.done.length ? '✓ encrypted: ' + r.done.join(', ') : 'nothing to encrypt - no plain-text secret found (already encrypted?)');
    if (r.skipped.length) console.log('⚠ skipped: ' + r.skipped.join('; '));
    console.log('Key used: ' + (process.env.ORADECK_SECRET_KEY ? 'ORADECK_SECRET_KEY (environment)' : KEY_FILE) + '   <- keep a backup of it; without it the encrypted values cannot be read.');
    return true;
  }
  if (has('--import-dbs')) {
    const file = path.resolve(_arg('--import-dbs') || path.join(BASE_DIR, 'databases.json')), HIDDEN = '*** stored encrypted ***';
    const bail = m => { console.error('✗ ' + m); process.exitCode = 1; return true; };
    if (!fs.existsSync(file)) return bail('file not found: ' + file + '   (copy databases.example.json to databases.json and fill it in)');
    let list; try { list = JSON.parse(fs.readFileSync(file, 'utf8')); } catch (e) { return bail(file + ' is not valid JSON: ' + e.message + '  (check commas, quotes and brackets)'); }
    let wrapper = null;                                                    // {"_help": [...notes...], "databases": [...]}  -> the notes are kept when the file is rewritten
    if (list && !Array.isArray(list) && Array.isArray(list.databases)) { wrapper = list; list = list.databases; }
    if (!Array.isArray(list) || !list.length) return bail('the file must contain a list of databases:  [ { "name": ..., "user": ..., "connectionString": ..., "password": ... } ]');
    const own = _ownDbRead().entries, problems = [], report = [];
    list.forEach((it, i) => {
      const where = 'entry #' + (i + 1) + (it && it.name ? ' (' + it.name + ')' : '');
      if (!it || typeof it !== 'object') { problems.push(where + ': not an object'); return; }
      const name = String(it.name || '').trim(), user = String(it.user || '').trim(), conn = String(it.connectionString || it.conn || '').trim(), pw = it.password == null ? '' : String(it.password);
      if (!name || !user || !conn) { problems.push(where + ': name, user and connectionString are required'); return; }
      if (/^(CHANGE-ME.*|type-the-password-here|put-the-password-here)$/i.test(pw.trim())) { problems.push(where + ': the password is still the sample text - type the real password'); return; }
      const fresh = !!pw && pw !== HIDDEN;
      let e = own.find(d => (it.id && d.id === it.id) || d.name === name);
      if (!e) {
        if (!fresh) { problems.push(where + ': password is missing'); return; }
        let id = 'agent_' + name.toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/^_+|_+$/g, '').slice(0, 30), n = 1; const base = id;
        while (own.some(d => d.id === id)) id = base + '_' + (++n);
        e = { id, name, user, password: pw, connectionString: conn }; own.push(e); report.push('added    ' + name + '  (' + id + ')');
      } else {
        const ch = e.user !== user || e.connectionString !== conn || (fresh && e.password !== pw);
        e.name = name; e.user = user; e.connectionString = conn; if (fresh) e.password = pw;
        report.push((ch ? 'updated  ' : 'same     ') + name + '  (' + e.id + ')');
      }
      it.id = e.id;
    });
    if (problems.length) return bail('nothing was imported - fix this first:\n   ' + problems.join('\n   '));
    _ownDbWrite(own);                                                      // encrypted + verified + atomic
    const clean = list.map(it => ({ id: it.id, name: String(it.name).trim(), user: String(it.user).trim(), connectionString: String(it.connectionString || it.conn).trim(), password: HIDDEN }));
    const tmp = file + '.tmp-' + process.pid; fs.writeFileSync(tmp, JSON.stringify(wrapper ? Object.assign({}, wrapper, { databases: clean }) : clean, null, 2) + '\n', { mode: 0o600 }); fs.renameSync(tmp, file);   // plain-text passwords are gone from the file
    console.log(report.join('\n'));
    console.log('✓ ' + list.length + ' database(s) saved ENCRYPTED in ' + OWN_DB_FILE + '.  The passwords were removed from ' + file + '.');
    console.log('  Key: ' + (process.env.ORADECK_SECRET_KEY ? 'ORADECK_SECRET_KEY' : KEY_FILE) + ' - back it up.   To change a password later: type the new one in that file and run --import-dbs again.');
    const inFile = new Set(list.map(it => it.id)), extra = own.filter(d => !inFile.has(d.id));
    if (extra.length) console.log('  ⚠ ALSO saved on this agent but NOT in this file (an import never removes anything): ' + extra.map(d => d.name + ' (' + d.id + ')').join(', ') + '\n    remove one with:  node alert_agent.js --remove-db <id>');
    console.log('  Test:  node alert_agent.js --test-db <id>      (a running agent picks the changes up by itself)');
    return true;
  }
  if (has('--list-dbs')) {
    const t = _loadTargets(); if (!t.size) console.log('No database yet. Add one with:  node alert_agent.js --add-db');
    for (const d of t.values()) console.log((d.id + '                    ').slice(0, 24) + (d.name + '                    ').slice(0, 24) + (d.user + '            ').slice(0, 14) + (d.password ? '[password encrypted]' : '[NO PASSWORD - cannot decrypt]') + '   ' + String(d.connectionString).slice(0, 70));
    return true;
  }
  if (has('--add-db')) {
    const own = _ownDbRead().entries;
    const name = (_arg('--name') || await _ask('Name shown in the dashboard (e.g. PROD-ORCL): ')).trim();
    const user = (_arg('--user') || await _ask('Oracle user (e.g. system, or "sys as sysdba"): ')).trim();
    const conn = (_arg('--conn') || await _ask('Connection string (host:port/service  or  full (DESCRIPTION=...)): ')).trim();
    const pw = process.env.DB_PASSWORD || await _ask('Password (not shown, stored encrypted): ', true);
    if (!name || !user || !conn || !pw) { console.error('✗ name, user, connection string and password are all required'); process.exitCode = 1; return true; }
    let id = 'agent_' + name.toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/^_+|_+$/g, '').slice(0, 30), n = 1; const base = id;
    while (own.some(d => d.id === id)) id = base + '_' + (++n);
    own.push({ id, name, user, password: pw, connectionString: conn });
    _ownDbWrite(own);
    console.log('✓ saved "' + name + '" as ' + id + ' (password encrypted in ' + OWN_DB_FILE + ').   Key: ' + (process.env.ORADECK_SECRET_KEY ? 'ORADECK_SECRET_KEY' : KEY_FILE) + ' - back it up.');
    console.log('  Test it:  node alert_agent.js --test-db ' + id + '      (a running agent picks the new database up by itself)');
    return true;
  }
  if (has('--remove-db')) {
    const id = _arg('--remove-db'), own = _ownDbRead().entries;
    if (!id || !own.some(d => d.id === id)) { console.error('✗ give the id of one of YOUR databases (see --list-dbs). The dashboard\'s databases are removed in the dashboard.'); process.exitCode = 1; return true; }
    _ownDbWrite(own.filter(d => d.id !== id)); console.log('✓ removed ' + id); return true;
  }
  if (has('--test-db')) {
    const id = _arg('--test-db'), db = id && _loadTargets().get(id);
    if (!db) { console.error('✗ unknown database id (see --list-dbs)'); process.exitCode = 1; return true; }
    try { oracledb = require('oracledb'); } catch (e) { console.error('✗ oracledb is not installed. Run: npm install oracledb'); process.exitCode = 1; return true; }
    try {
      const rows = await _runQuery(id, `SELECT SYS_CONTEXT('USERENV','DB_NAME') AS DB, SYS_CONTEXT('USERENV','SERVER_HOST') AS HOST, SYS_CONTEXT('USERENV','CON_NAME') AS CON FROM DUAL`, { callTimeoutMs: 20000 });
      console.log('✓ connected to ' + db.name + ': ' + JSON.stringify(rows[0]));
      try { await _runQuery(id, 'SELECT COUNT(*) AS C FROM V$INSTANCE', { callTimeoutMs: 20000 }); console.log('✓ the user can read V$ views'); } catch (e) { console.log('⚠ cannot read V$ views: ' + e.message.split('\n')[0] + '  (grant SELECT_CATALOG_ROLE to the monitoring user)'); }
    } catch (e) { console.error('✗ ' + String(e.message).split('\n')[0]); process.exitCode = 1; }
    for (const m of _pools.values()) { try { await m.pool.close(0); } catch (_) {} }
    return true;
  }
  return false;
}

// ── 7. STAND-ALONE AGENT PROCESS (own HTTP listener, token protected) ────────────────────────────────────────────────────────
async function _runAgent() {
  const fail = m => { console.error('✗ ' + m); process.exit(1); };
  let express; try { express = require('express'); } catch (e) { fail('express is not installed. Run: npm install express oracledb nodemailer ssh2'); }
  try { oracledb = require('oracledb'); } catch (e) { fail('oracledb is not installed. Run: npm install oracledb'); }
  const host = process.env.AGENT_HOST || '127.0.0.1', port = Number(process.env.AGENT_PORT) || 8090, token = process.env.AGENT_TOKEN || '';
  const isLocal = /^(127\.|localhost$|::1$|\[::1\]$)/i.test(host);
  if (!isLocal && !token && process.env.AGENT_ALLOW_NO_TOKEN !== '1')
    fail('AGENT_HOST=' + host + ' is reachable from the network but AGENT_TOKEN is not set. Anybody could read/clear alerts and change the agent. Set AGENT_TOKEN (long random text, and the same AGENT_TOKEN in the dashboard .env), or AGENT_HOST=127.0.0.1.');
  try { _registryKey(); } catch (e) { fail(e.message); }
  _loadTargets();

  const app = express(); app.disable('x-powered-by');
  const bad = new Map();                                                  // simple brake against token guessing: 10 wrong tokens / minute / address
  app.use((req, res, next) => {
    if (req.path === '/health') return res.json({ ok: true, role: 'agent', pid: process.pid, uptimeSec: Math.round(process.uptime()) });
    if (!req.path.startsWith('/api/alerts')) return res.status(404).end();
    if (token) {
      const ip = req.ip || (req.socket && req.socket.remoteAddress) || '?', k = ip + ':' + Math.floor(Date.now() / 60000);
      if ((bad.get(k) || 0) >= 10) return res.status(429).json({ ok: false, error: 'Too many wrong tokens - wait a minute' });
      const got = Buffer.from(String(req.headers['x-agent-token'] || (/^Bearer (.+)$/i.exec(req.headers.authorization || '') || [])[1] || '')), want = Buffer.from(token);
      if (got.length !== want.length || !crypto.timingSafeEqual(got, want)) { bad.set(k, (bad.get(k) || 0) + 1); if (bad.size > 500) bad.clear(); return res.status(401).json({ ok: false, error: 'Bad agent token' }); }
    }
    next();
  });
  app.use(express.json({ limit: '512kb' }));
  const inst = _alertAgentCore(app, _agentDeps());
  app.use((err, req, res, next) => { if (res.headersSent) return next(err); res.status(err && err.status === 413 ? 413 : 400).json({ ok: false, error: 'Bad request' }); });
  if (inst && inst.refused) fail('another Alert Agent already runs on this data folder (see the message above).');

  if (process.env.HEARTBEAT_URL) {                                        // dead-man's switch (e.g. healthchecks.io): pinged only while the agent really completes cycles
    const http = require('http'), https = require('https');
    const fresh = () => !!inst._status.lastCycleAt && Date.now() - inst._status.lastCycleAt < Math.max(180000, ((inst._cfg().intervalSec) || 60) * 3000);
    const ping = () => { if (!fresh()) return; try { const u = new URL(process.env.HEARTBEAT_URL); const r = (u.protocol === 'https:' ? https : http).get(u, { timeout: 10000 }, x => x.resume()); r.on('error', () => {}); r.on('timeout', () => r.destroy()); } catch (e) {} };
    setInterval(ping, 60000).unref();
  }
  setInterval(() => { try { _prunePools(); } catch (_) {} }, 60000).unref();

  let server;
  const tls = process.env.AGENT_TLS_CERT && process.env.AGENT_TLS_KEY;
  if (tls) server = require('https').createServer({ cert: fs.readFileSync(process.env.AGENT_TLS_CERT), key: fs.readFileSync(process.env.AGENT_TLS_KEY) }, app);
  else server = require('http').createServer(app);
  server.listen(port, host, () => {
    const proto = tls ? 'https' : 'http';
    console.log('✓ OraDeck ALERT AGENT running on ' + proto + '://' + host + ':' + port + '   pid ' + process.pid + '   databases: ' + _loadTargets().size + '   token: ' + (token ? 'required' : 'NOT SET (local only)'));
    console.log('  Dashboard .env:  ALERT_AGENT_URL=' + proto + '://' + (host === '0.0.0.0' ? '<this-server>' : host) + ':' + port + (token ? '   AGENT_TOKEN=<the same token>' : ''));
    if (!tls && !isLocal) console.log('  ⚠ traffic to the agent is not encrypted (http). Put it behind a VPN / reverse proxy with TLS, or set AGENT_TLS_CERT + AGENT_TLS_KEY.');
  });
  server.on('error', e => fail('cannot listen on ' + host + ':' + port + ' - ' + (e.code === 'EADDRINUSE' ? 'the port is already used (another agent running?)' : e.message)));
  process.on('unhandledRejection', r => console.warn('[unhandledRejection] caught:', (r && r.message) || r));
  process.on('uncaughtException', e => console.error('[uncaughtException] caught:', (e && e.stack) || e));
  const stop = sig => { console.log('[agent] ' + sig + ' - shutting down'); const t = setTimeout(() => process.exit(0), 8000); t.unref(); server.close(() => {}); Promise.all([..._pools.values()].map(m => Promise.resolve(m.pool.close(2)).catch(() => {}))).finally(() => process.exit(0)); };
  process.on('SIGINT', () => stop('SIGINT')); process.on('SIGTERM', () => stop('SIGTERM'));
}

// ── 7b. EMBEDDED MODE (agent on the SAME server as the dashboard: it runs inside the dashboard process and is served on the dashboard's own port, 8080) ─
//  server.js calls  require('./alert_agent.js').embed(app)  when ALERT_AGENT_URL is not set. Same databases, same encrypted credentials, same checks as the stand-alone agent.
function _embed(app) {
  try { oracledb = require('oracledb'); } catch (e) { throw new Error('oracledb is not installed'); }
  _EMBEDDED = true; _registryKey(); _loadTargets();
  const inst = _alertAgentCore(app, _agentDeps());
  setInterval(() => { try { _prunePools(); } catch (_) {} }, 60000).unref();
  return inst;
}

// ── exports + start ───────────────────────────────────────────────────────────────────────────────────────────────────
//  require('./alert_agent.js')(app, deps)  -> server.js runs the agent inside the dashboard (old behaviour, deps supplied by server.js)
//  node alert_agent.js                     -> the agent runs on its own
module.exports = _alertAgentCore;
module.exports.standalone = _runAgent;
module.exports.embed = _embed;
if (require.main === module) {
  (async () => {
    const envFile = _loadEnvFile();
    _decryptEnvSecrets();
    try { if (await _cli()) return; } catch (e) { console.error('✗ ' + e.message); process.exit(1); }
    if (envFile) console.log('[agent] settings from ' + envFile);
    await _runAgent();
  })().catch(e => { console.error('✗ ' + ((e && e.message) || e)); process.exit(1); });
}
