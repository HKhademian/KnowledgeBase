import { DOCTOR_CHECKS } from './checks.mjs';
import { runFixes } from './fix.mjs';

export async function runDoctor(opts = {}) {
  let fixes = null;
  if (opts.fix === true) {
    fixes = await runFixes(opts);
  }

  const checks = [];

  for (const entry of DOCTOR_CHECKS) {
    try {
      const result = await entry.fn(opts);
      checks.push({
        id: result.id ?? entry.id,
        name: String(result.name ?? entry.id),
        status:
          result.status === 'pass' || result.status === 'warn' || result.status === 'fail'
            ? result.status
            : 'fail',
        detail: String(result.detail ?? ''),
        remediation: String(result.remediation ?? ''),
      });
    } catch (err) {
      checks.push({
        id: entry.id,
        name: entry.id,
        status: 'fail',
        detail: `Unexpected check error: ${err?.message ?? String(err)}`,
        remediation: 'Inspect the underlying error and re-run kb doctor',
      });
    }
  }

  let pass = 0;
  let warn = 0;
  let fail = 0;
  for (const c of checks) {
    if (c.status === 'pass') pass += 1;
    else if (c.status === 'warn') warn += 1;
    else fail += 1;
  }

  return {
    ok: fail === 0,
    summary: {
      pass,
      warn,
      fail,
      total: checks.length,
    },
    checks,
    ...(fixes !== null ? { fixes } : {}),
  };
}

export function formatDoctorReport(report, opts = {}) {
  if (opts.json === true) {
    return `${JSON.stringify(report, null, 2)}\n`;
  }

  const lines = ['kb doctor — 12-point health & security check', ''];

  for (const check of report.checks ?? []) {
    const badge =
      check.status === 'pass' ? '[PASS]' : check.status === 'warn' ? '[WARN]' : '[FAIL]';
    lines.push(`${badge} ${check.id} ${check.name}`);
    if (check.detail) {
      lines.push(`       ${check.detail}`);
    }
    if ((check.status === 'fail' || check.status === 'warn') && check.remediation) {
      lines.push(`       Remediation: ${check.remediation}`);
    }
  }

  const s = report.summary ?? { pass: 0, warn: 0, fail: 0, total: 0 };
  lines.push('');
  lines.push(
    `Summary: ${report.ok ? 'OK' : 'FAILED'} (pass=${s.pass}, warn=${s.warn}, fail=${s.fail}, total=${s.total})`
  );

  return `${lines.join('\n')}\n`;
}
