#!/usr/bin/env python3
"""Policy Gate（演算法 3.1）— 對應論文 ch3 §3.5、§3.7.3、§3.9.1（2026-09-29 修訂版：新增例外清單；
2026-10-25 修訂版：改為 KEV、CVSS ≥ 7.0、EPSS ≥ 0.088 任一成立即 BLOCK）

放在各實驗 repository 的 .github/scripts/policy_gate.py，由 devsecops.yml 的 Stage 4 呼叫；
也可在本機對保存的 grype-results.json 重跑（RQ4 的閾值與 CVSS 來源敏感度分析）。

輸入
  grype-results.json   Grype 預設模式輸出（不可加 --by-cve：Grype 0.111.0 的 --by-cve 會丟掉 NVD 紀錄，
                       CVSS 只剩 GitHub Advisory 的分數，例如 mongoose CVE-2022-2564 由 NVD 9.8 變成 7.0）
  feeds/epss.csv.gz    凍結的 FIRST EPSS 快照（全量）
  feeds/kev.json       凍結的 CISA KEV 目錄
  feeds/SHA256SUMS     上述兩檔的 SHA-256；不符即判 FAIL
  .github/security/exceptions.json（選用）
                       例外清單：經確認為誤判（false_positive）或經核可接受風險（risk_accepted）的漏洞，
                       每筆須有識別碼、套件@版本、理由、核可者與到期日。有效例外不參與判定，另列於 excepted；
                       過期者自動失效（照常判定）；檔案存在但格式錯誤判 FAIL。
                       例外清單取自 repository（受版本控制與審查），不取自 artifact。

判定（每筆漏洞，依序；任一 BLOCK 條件成立即 BLOCK）
  KEV 命中                              → BLOCK（已遭利用）
  CVSS ≥ 7.0                            → BLOCK（High 以上）
  EPSS ≥ 閾值（0.088）                  → BLOCK（可能遭利用）
  4.0 ≤ CVSS < 7.0                      → WARN（Medium：允許部署，提醒修補）
  其他                                  → PASS（Low 以下，未達門檻）
缺值（2026-10-25 起）：缺值不參與判定——EPSS 缺值視為未達 EPSS 條件；沒有 CVSS v3.1 分數視為未達
  CVSS 條件（不以其他版本或 Grype 嚴重度代替）。KEV 與 EPSS 條件照常檢查；都不成立者 PASS（原因 CVSS_MISSING）。
整份報告取最嚴重者（BLOCK > WARN > PASS）。
WARN 與 PASS 均允許部署；判定只決定「能否部署」，所有漏洞（含 PASS）另由 remediation.py 依嚴重度排定修補期限。

缺值原則：缺值不參與判定，也不讓整條管線因個別缺值而無法運作（全擋會使真實專案每次都失敗）；
缺值筆數另記於 data_gaps，供論文報告。
只有系統層級的輸入異常（掃描報告缺失或格式錯誤、快照缺失或雜湊不符）才判 FAIL。

修補版本（2026-11-09 新增，不參與判定）：每筆記錄 Grype 的 fix.state（fixed／not-fixed／wont-fix／unknown）與
fix.versions；另彙總 BLOCK 中尚無修補版本者（fix.block_without_fix），這類漏洞無法以升級套件解決，
只能移除套件、改用替代方案或列入例外（論文 §3.5.3）。

CVSS 來源（只採 v3.1）：NVD 紀錄的 Primary v3.1 → NVD 紀錄任一 v3.1 → GHSA 紀錄 v3.1 → 缺值。
另記錄 GHSA 的 v3.1 分數（cvss_ghsa），供 CVSS 來源敏感度分析（表 4.13g）。
"""
import argparse
import csv
import gzip
import hashlib
import io
import json
import os
import re
import sys
from datetime import date, datetime, timezone

CVE_RE = re.compile(r'^CVE-\d{4}-\d{4,}$')
RANK = {'PASS': 0, 'WARN': 1, 'BLOCK': 2}


class InputError(Exception):
    """系統層級的輸入異常：整份判定為 FAIL。"""


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def check_sums(sums_path, files):
    try:
        lines = open(sums_path, encoding='utf-8').read().split('\n')
    except OSError as e:
        raise InputError(f'SHA256SUMS 無法讀取：{e}')
    want = {}
    for line in lines:
        if line.strip():
            digest, name = line.split(None, 1)
            want[os.path.basename(name.strip().lstrip('*'))] = digest.lower()
    got = {}
    for p in files:
        name = os.path.basename(p)
        if not os.path.exists(p):
            raise InputError(f'快照缺失：{p}')
        got[name] = sha256(p)
        if want.get(name) != got[name]:
            raise InputError(f'快照雜湊不符：{name}')
    return got


def load_epss(path):
    try:
        raw = gzip.open(path, 'rt', encoding='utf-8').read() if path.endswith('.gz') else open(path, encoding='utf-8').read()
    except OSError as e:
        raise InputError(f'EPSS 快照無法讀取：{e}')
    meta = {}
    lines = raw.split('\n')
    if lines and lines[0].startswith('#'):
        for kv in lines[0].lstrip('#').split(','):
            if ':' in kv:
                k, v = kv.split(':', 1)
                meta[k.strip()] = v.strip()
        lines = lines[1:]
    reader = csv.DictReader(io.StringIO('\n'.join(lines)))
    if not reader.fieldnames or not {'cve', 'epss'} <= set(reader.fieldnames):
        raise InputError('EPSS 快照缺少 cve、epss 欄位')
    scores = {r['cve']: float(r['epss']) for r in reader if r.get('cve')}
    if not scores:
        raise InputError('EPSS 快照是空的')
    return scores, meta


def load_kev(path):
    try:
        d = json.load(open(path, encoding='utf-8'))
    except (OSError, ValueError) as e:
        raise InputError(f'KEV 快照無法讀取：{e}')
    vulns = d.get('vulnerabilities') if isinstance(d, dict) else None
    if not isinstance(vulns, list) or not vulns:
        raise InputError('KEV 快照缺少 vulnerabilities')
    return {v['cveID'] for v in vulns if isinstance(v, dict) and CVE_RE.match(str(v.get('cveID', '')))}, \
        {'catalogVersion': d.get('catalogVersion'), 'dateReleased': d.get('dateReleased'), 'count': len(vulns)}


EXC_TYPES = {'false_positive', 'risk_accepted'}
EXC_FIELDS = ('id', 'package', 'type', 'justification', 'approved_by', 'expires')


def load_exceptions(path, as_of):
    """回傳 (有效例外, 已過期例外)。檔案存在但格式錯誤 → InputError（FAIL）。"""
    if not path:
        return [], []
    try:
        d = json.load(open(path, encoding='utf-8'))
    except (OSError, ValueError) as e:
        raise InputError(f'例外清單無法讀取：{e}')
    items = d.get('exceptions') if isinstance(d, dict) else None
    if not isinstance(items, list):
        raise InputError('例外清單缺少 exceptions 陣列')
    active, expired = [], []
    for i, e in enumerate(items):
        if not isinstance(e, dict) or any(not str(e.get(k, '')).strip() for k in EXC_FIELDS):
            raise InputError(f'例外清單第 {i + 1} 筆缺少必要欄位（{"、".join(EXC_FIELDS)}）')
        if e['type'] not in EXC_TYPES:
            raise InputError(f'例外清單第 {i + 1} 筆 type 須為 false_positive 或 risk_accepted')
        try:
            exp = date.fromisoformat(e['expires'])
        except ValueError:
            raise InputError(f'例外清單第 {i + 1} 筆 expires 須為 YYYY-MM-DD')
        (active if exp >= as_of else expired).append(e)
    return active, expired


def match_exception(f, active):
    ids = set(f['cve_candidates']) | {f['reported_id']}
    pkg = f'{f["package"]}@{f["version"]}'
    for e in active:
        if e['id'] in ids and e['package'] == pkg:
            return {k: e[k] for k in EXC_FIELDS}
    return None


def scores(entries, version_prefix=None, kind=None):
    out = []
    for c in entries or []:
        if version_prefix and not str(c.get('version', '')).startswith(version_prefix):
            continue
        if kind and c.get('type') != kind:
            continue
        s = (c.get('metrics') or {}).get('baseScore')
        if isinstance(s, (int, float)):
            out.append(float(s))
    return out


def resolve_cvss(vuln, related):
    nvd = [r for r in related if str(r.get('namespace', '')).startswith('nvd')]
    nvd_cvss = [c for r in nvd for c in r.get('cvss') or []]
    # 只採 CVSS v3.1（門檻依據為 v3.1 規格）；v4.0、v2 分數計算方式不同，不混用
    for source, vals in (('nvd-primary-v3.1', scores(nvd_cvss, '3.1', 'Primary')),
                         ('nvd-v3.1', scores(nvd_cvss, '3.1')),
                         ('ghsa-v3.1', scores(vuln.get('cvss'), '3.1'))):
        if vals:
            return max(vals), source
    return None, 'missing'


def classify(strategy, cvss, epss, kev, epss_t, cvss_t, cvss_medium=4.0, severity=None):
    """strategy 1＝CVSS ≥ 7、2＝再加 EPSS、3＝再加 KEV（即演算法 3.1）。
    BLOCK 條件依 KEV → CVSS → EPSS 的順序檢查，原因記第一個成立者；都不成立時 Medium 判 WARN。
    缺值不參與判定：CVSS（v3.1）或 EPSS 缺值時，該項條件視為不成立。severity 參數保留未用。"""
    if strategy == 3 and kev:
        return 'BLOCK', 'KEV'
    if cvss is not None and cvss >= cvss_t:
        return 'BLOCK', 'CVSS'
    if strategy >= 2 and epss is not None and epss >= epss_t:
        return 'BLOCK', 'EPSS'
    if cvss is not None and cvss >= cvss_medium:
        return 'WARN', 'MEDIUM'
    return 'PASS', 'CVSS_MISSING' if cvss is None else 'BELOW_THRESHOLD'


def overall(labels):
    return max(labels, key=RANK.get) if labels else 'PASS'


def evaluate(grype_path, epss_path, kev_path, sums_path, epss_t=0.088, cvss_t=7.0, exceptions_path=None, as_of=None,
             cvss_medium=4.0):
    as_of = as_of or datetime.now(timezone.utc).date()
    feed_sha = check_sums(sums_path, [epss_path, kev_path])
    active_exc, expired_exc = load_exceptions(exceptions_path, as_of)
    epss_map, epss_meta = load_epss(epss_path)
    kev_set, kev_meta = load_kev(kev_path)
    try:
        report = json.load(open(grype_path, encoding='utf-8'))
    except (OSError, ValueError) as e:
        raise InputError(f'掃描報告無法讀取：{e}')
    matches = report.get('matches') if isinstance(report, dict) else None
    if not isinstance(matches, list):
        raise InputError('掃描報告缺少 matches（缺少掃描不等於沒有漏洞）')

    findings = []
    for m in matches:
        v = m.get('vulnerability') or {}
        related = m.get('relatedVulnerabilities') or []
        vid = str(v.get('id', ''))
        cves = sorted({vid} if CVE_RE.match(vid) else {r['id'] for r in related if CVE_RE.match(str(r.get('id', '')))})
        cvss, cvss_src = resolve_cvss(v, related)
        ghsa = scores(v.get('cvss'), '3.1')
        epss_vals = [epss_map[c] for c in cves if c in epss_map]
        f = {
            'reported_id': vid,
            'cve': cves[0] if len(cves) == 1 else None,
            'cve_candidates': cves,
            'cve_mapping': 'unique' if len(cves) == 1 else ('none' if not cves else 'ambiguous'),
            'package': (m.get('artifact') or {}).get('name'),
            'version': (m.get('artifact') or {}).get('version'),
            'severity': v.get('severity'),
            'cvss': cvss, 'cvss_source': cvss_src,
            'cvss_ghsa': max(ghsa) if ghsa else None,
            # 多個 CVE 對應時保守處理：EPSS 取最大、任一列於 KEV 即視為 KEV
            'epss': max(epss_vals) if epss_vals else None,
            'kev': any(c in kev_set for c in cves),
            # Grype 內建欄位僅供交叉核對，不參與判定
            'grype_epss': (v.get('epss') or [{}])[0].get('epss'),
            'grype_kev': bool(v.get('knownExploited')),
            # 修補版本：只記錄、不參與判定
            'fix_state': (v.get('fix') or {}).get('state') or 'unknown',
            'fix_versions': list((v.get('fix') or {}).get('versions') or []),
        }
        for s in (1, 2, 3):
            f[f's{s}'], f[f's{s}_reason'] = classify(s, f['cvss'], f['epss'], f['kev'], epss_t, cvss_t,
                                                     cvss_medium, f['severity'])
        f['decision'], f['reason'] = f['s3'], f['s3_reason']
        f['exception'] = match_exception(f, active_exc)
        findings.append(f)

    label = lambda f: f['cve'] or f['reported_id']
    gated = [f for f in findings if not f['exception']]   # 有效例外不參與判定
    return {
        'decision': overall([f['decision'] for f in gated]),
        'strategies': {f's{s}': overall([f[f's{s}'] for f in gated]) for s in (1, 2, 3)},
        'thresholds': {'epss': epss_t, 'cvss': cvss_t, 'cvss_medium': cvss_medium},
        'total': len(findings),
        'block_ids': [label(f) for f in gated if f['decision'] == 'BLOCK'],
        'warn_ids': [label(f) for f in gated if f['decision'] == 'WARN'],
        'kev_ids': [label(f) for f in findings if f['kev']],
        'excepted_ids': [label(f) for f in findings if f['exception']],
        'exceptions': {'as_of': as_of.isoformat(), 'active': len(active_exc),
                       'expired': [f"{e['id']} {e['package']}（{e['expires']} 到期）" for e in expired_exc]},
        'fix': {
            'states': {s: sum(f['fix_state'] == s for f in gated) for s in sorted({f['fix_state'] for f in gated})},
            'block_without_fix': [label(f) for f in gated if f['decision'] == 'BLOCK' and f['fix_state'] != 'fixed'],
        },
        'data_gaps': {
            'cvss_missing': sum(f['cvss'] is None for f in findings),
            'epss_missing': sum(f['epss'] is None for f in findings),
            'cve_unmapped': sum(f['cve_mapping'] == 'none' for f in findings),
            'cve_ambiguous': sum(f['cve_mapping'] == 'ambiguous' for f in findings),
        },
        'feeds': {'epss': epss_meta, 'kev': kev_meta, 'sha256': feed_sha},
        'grype_results_sha256': sha256(grype_path),
        'findings': findings,
    }


def scenario_check(result, expect, target_cve=None, target_reason=None, target_package=None):
    """情境判準（§3.9.1）：
    (1) 整份判定符合預期；(2) 目標 CVE 被偵測到，且判定與原因符合預期；
    (3) 歸因：使整份判定達到預期等級的漏洞全部來自植入套件（target_package，例 lodash@4.17.4），
        基底套件不得有任何漏洞達到該等級。植入套件本身的其他漏洞另行列出（例：lodash@4.17.4 同時含
        CVE-2019-10744 與 CVE-2026-4800，無法以換版本分開）。
    另記錄三策略在管線層級的判定，以區分 CVE 層級與管線層級的策略差異。"""
    if result['decision'] == 'FAIL':
        return {'ok': False, 'why': 'FAIL: ' + result.get('reason', '')}
    checks = {'decision': result['decision'] == expect}
    if target_cve:
        gated = [f for f in result['findings'] if not f.get('exception')]
        # 目標可為 CVE 或無 CVE 的 GHSA 識別碼
        is_target = lambda f: target_cve in f['cve_candidates'] or target_cve == f['reported_id']
        hits = [f for f in gated if is_target(f)]
        in_pkg = lambda f: target_package and f'{f["package"]}@{f["version"]}' == target_package
        causes = [f for f in gated if RANK[f['decision']] >= RANK[expect]]
        checks['target_found'] = bool(hits)
        checks['target_decision'] = any(f['decision'] == expect for f in hits)
        if target_reason:
            checks['target_reason'] = any(f['reason'] == target_reason for f in hits)
        outside = [f['cve'] or f['reported_id'] for f in causes if not is_target(f) and not in_pkg(f)]
        checks['causes_only_from_planted_package'] = not outside
        info = {'base_package_causes': outside,
                'planted_package_other_causes': [f['cve'] or f['reported_id'] for f in causes
                                                 if not is_target(f) and in_pkg(f)]}
    else:
        info = {}
    return {'ok': all(checks.values()), 'expect': expect, 'target_cve': target_cve,
            'target_reason': target_reason, 'target_package': target_package, 'checks': checks, **info,
            'pipeline_level_strategies': result.get('strategies')}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('grype_json')
    ap.add_argument('--epss', default='feeds/epss.csv.gz')
    ap.add_argument('--kev', default='feeds/kev.json')
    ap.add_argument('--sums', default='feeds/SHA256SUMS')
    ap.add_argument('--epss-threshold', type=float, default=float(os.environ.get('EPSS_THRESHOLD', '0.088')))
    ap.add_argument('--cvss-threshold', type=float, default=float(os.environ.get('CVSS_THRESHOLD', '7.0')))
    ap.add_argument('--cvss-medium', type=float, default=float(os.environ.get('CVSS_MEDIUM', '4.0')),
                    help='Medium 下限：未被阻擋且 CVSS 達此值者判 WARN')
    ap.add_argument('--exceptions', help='例外清單 JSON（選用；指定但無法讀取或格式錯誤即 FAIL）')
    ap.add_argument('--as-of', type=date.fromisoformat, help='例外到期判斷日（預設今日 UTC；重跑分析時指定以求可重現）')
    ap.add_argument('--out', default='decision.json')
    ap.add_argument('--expect', help='情境預期判定（PASS／WARN／BLOCK）')
    ap.add_argument('--target-cve')
    ap.add_argument('--target-reason', help='例：KEV、CVSS、EPSS、MEDIUM、BELOW_THRESHOLD')
    ap.add_argument('--target-package', help='植入套件，例 lodash@4.17.4')
    ap.add_argument('--check-out', default='scenario-check.json')
    a = ap.parse_args()
    try:
        result = evaluate(a.grype_json, a.epss, a.kev, a.sums, a.epss_threshold, a.cvss_threshold, a.exceptions, a.as_of,
                          a.cvss_medium)
    except InputError as e:
        result = {'decision': 'FAIL', 'reason': str(e), 'findings': []}
    json.dump(result, open(a.out, 'w', encoding='utf-8'), ensure_ascii=False, indent=2)
    if a.expect:
        chk = scenario_check(result, a.expect, a.target_cve, a.target_reason, a.target_package)
        json.dump(chk, open(a.check_out, 'w', encoding='utf-8'), ensure_ascii=False, indent=2)
        print(f"Scenario check: {'OK' if chk['ok'] else 'NOT OK'} {json.dumps({k: v for k, v in chk.items() if k not in ('expect', 'ok')}, ensure_ascii=False)}", file=sys.stderr)
    gaps = result.get('data_gaps', {})
    print(f"Policy Gate: {result['decision']}  BLOCK={len(result.get('block_ids', []))} "
          f"WARN={len(result.get('warn_ids', []))} KEV={len(result.get('kev_ids', []))} "
          f"EXCEPTED={len(result.get('excepted_ids', []))} "
          f"BLOCK_NO_FIX={len((result.get('fix') or {}).get('block_without_fix', []))} gaps={gaps}"
          + (f"  reason={result['reason']}" if result['decision'] == 'FAIL' else ''), file=sys.stderr)
    print(result['decision'])


if __name__ == '__main__':
    main()
