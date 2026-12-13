/**
 * Shared types, severity weights, and score calculation helpers for passive security auditing.
 */

const SEVERITY_ORDER = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  info: 1,
};

const SEVERITY_PENALTY = {
  critical: 25,
  high: 15,
  medium: 8,
  low: 3,
  info: 0,
};

/**
 * Create a standardized security finding object.
 */
function createFinding({
  id,
  title,
  severity = 'info',
  category = 'General',
  cwe = null,
  owasp = null,
  description,
  evidence = null,
  remediation = null,
  codeSnippet = null,
}) {
  return {
    id,
    title,
    severity: SEVERITY_ORDER[severity] ? severity : 'info',
    category,
    cwe,
    owasp,
    description,
    evidence,
    remediation,
    codeSnippet,
  };
}

/**
 * Create a standardized diagnostic error object so every network, DNS, TLS, HTTP, or parser error
 * is surfaced cleanly to the client.
 */
function createDiagnosticError({
  stage,
  code = 'UNKNOWN_ERROR',
  message,
  details = null,
  recoverable = false,
}) {
  return {
    stage,
    code,
    message,
    details,
    recoverable,
    timestamp: new Date().toISOString(),
  };
}

/**
 * Compute an overall 0-100 posture score and letter grade from findings and diagnostic errors.
 */
function calculateScore(findings = [], errors = []) {
  let penalty = 0;

  for (const finding of findings) {
    penalty += SEVERITY_PENALTY[finding.severity] || 0;
  }

  // Unrecoverable transport/TLS errors reduce score further so failed/broken TLS isn't graded A+
  for (const err of errors) {
    if (!err.recoverable) {
      penalty += 15;
    } else {
      penalty += 3;
    }
  }

  const score = Math.max(0, Math.min(100, 100 - penalty));

  let grade = 'F';
  if (score >= 95) grade = 'A+';
  else if (score >= 88) grade = 'A';
  else if (score >= 80) grade = 'B+';
  else if (score >= 70) grade = 'B';
  else if (score >= 60) grade = 'C';
  else if (score >= 45) grade = 'D';

  const summary = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
    totalFindings: findings.length,
    totalErrors: errors.length,
  };

  for (const f of findings) {
    if (Object.prototype.hasOwnProperty.call(summary, f.severity)) {
      summary[f.severity] += 1;
    }
  }

  return { score, grade, summary };
}

/**
 * Sort findings from highest severity to lowest.
 */
function sortFindings(findings = []) {
  return [...findings].sort(
    (a, b) => (SEVERITY_ORDER[b.severity] || 0) - (SEVERITY_ORDER[a.severity] || 0)
  );
}

module.exports = {
  SEVERITY_ORDER,
  createFinding,
  createDiagnosticError,
  calculateScore,
  sortFindings,
};
