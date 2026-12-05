# Eval (seed 7)

```text
seed 7: 339 events, 23 findings

rule     TP  FP  FN  FN known-limit  precision  recall  recall excl. known limits
-------  --  --  --  --------------  ---------  ------  -------------------------
WEL-001  13  0   11  11              100.0%     54.2%   100.0%                   
WEL-002  8   0   6   6               100.0%     57.1%   100.0%                   
WEL-003  3   1   0   0               75.0%      100.0%  100.0%                   
WEL-004  1   1   0   0               50.0%      100.0%  100.0%                   
WEL-005  1   0   1   1               100.0%     50.0%   100.0%                   
WEL-006  2   0   0   0               100.0%     100.0%  100.0%                   
WEL-007  1   0   0   0               100.0%     100.0%  100.0%                   
WEL-008  2   0   0   0               100.0%     100.0%  100.0%                   
WEL-009  2   0   0   0               100.0%     100.0%  100.0%                   
WEL-010  1   0   0   0               100.0%     100.0%  100.0%                   
WEL-011  3   0   1   1               100.0%     75.0%   100.0%                   
WEL-012  3   0   1   1               100.0%     75.0%   100.0%                   
ALL      40  2   20  20              95.2%      66.7%   100.0%                   

Misses:
  WEL-001: missed records [10328, 10329, 10330, 10331, 10332, 10333, 10334, 10335, 10336, 10337, 10338] (11 known-limit)
  WEL-002: missed records [10217, 10234, 10243, 10244, 10245, 10246] (6 known-limit)
  WEL-005: missed records [10321] (1 known-limit)
  WEL-011: missed records [10306] (1 known-limit)
  WEL-012: missed records [10305] (1 known-limit)

False positives:
  WEL-003: false-positive records [10339]
  WEL-004: false-positive records [10297]

Scenarios:
  [ok] hard_negative hn-admin-service: expected -; fired -
  [ok] hard_negative hn-mistype: expected -; fired -
  [ok] hard_negative hn-nonpriv-group: expected -; fired -
  [ok] hard_negative hn-tobase64: expected -; fired -
  [ok] hard_negative hn-certutil-hash: expected -; fired -
  [ok] hard_negative hn-rundll32-cpl: expected -; fired -
  [ok] hard_negative hn-system-task: expected -; fired -
  [ok] hard_negative hn-stale-creds: expected -; fired -
  [ok] attack        spray-to-service-to-clear: expected WEL-002,WEL-003,WEL-006,WEL-008; fired WEL-002,WEL-003,WEL-006,WEL-008
  [ok] attack        rdp-bruteforce-to-persistence: expected WEL-001,WEL-003,WEL-007,WEL-009,WEL-010,WEL-011,WEL-012; fired WEL-001,WEL-003,WEL-007,WEL-009,WEL-010,WEL-011,WEL-012
  [ok] attack        runas-privs-amsi-mshta-clear: expected WEL-004,WEL-005,WEL-008,WEL-011,WEL-012; fired WEL-004,WEL-005,WEL-008,WEL-011,WEL-012
  [ok] attack        cradle-and-regsvr32: expected WEL-011,WEL-012; fired WEL-011,WEL-012
  [expected gap] known_limit   slow-spray: expected WEL-002; fired -
  [expected gap] known_limit   renamed-lolbin: expected WEL-012; fired -
  [expected gap] known_limit   split-encoded-command: expected WEL-011; fired -
  [expected gap] known_limit   admin-looking-name: expected WEL-005; fired -
  [expected gap] known_limit   distributed-bruteforce: expected WEL-001,WEL-003; fired WEL-003
  [expected gap] known_fp      vpn-new-address: expected -; fired WEL-003
  [expected gap] known_fp      admin-runas: expected -; fired WEL-004
```
