// n8n Code node: Validate TheHive Review. Mode: Run Once for Each Item.
const prepared = $('Prepare TheHive Review').item.json;
const reply = $json;
const actions = new Set(['escalate_to_case', 'analyst_review', 'likely_false_positive']);
const evidence = new Map(prepared.evidence_catalog.map(entry => [entry.id, entry]));

const fieldPattern = /^(ACTION|FP|EVIDENCE|REASON|NEXT)\s*:\s*(.+)$/i;

function stripFieldMarkup(line) {
  return line.trim().replace(/^(?:[-*]\s+|\d+[.)]\s+)/, '').replace(/\*\*/g, '');
}

function parseVerdict(value) {
  const raw = value.trim();
  const blocks = [...raw.matchAll(/^[ \t]*```(?:json|text|plaintext)?[ \t]*\r?\n([\s\S]*?)\r?\n[ \t]*```[ \t]*$/gim)];
  if (blocks.length > 1) return null;
  let content = raw;
  if (blocks.length === 1) {
    const block = blocks[0];
    const outside = raw.slice(0, block.index) + '\n' + raw.slice(block.index + block[0].length);
    if (/[{}]|```/.test(outside) || outside.split(/\r?\n/).some(line =>
      fieldPattern.test(stripFieldMarkup(line)))) return null;
    content = block[1].trim();
  }

  if (content.startsWith('{') || content.startsWith('[')) {
    try {
      return JSON.parse(content);
    } catch {
      return null;
    }
  }

  const fields = new Map();
  for (const rawLine of content.split(/\r?\n/)) {
    const line = stripFieldMarkup(rawLine);
    if (!line) continue;
    const field = fieldPattern.exec(line);
    if (!field) return null;
    const key = field[1].toUpperCase();
    if (fields.has(key)) return null;
    fields.set(key, field[2].trim());
  }
  if (fields.size !== 5) return null;

  const fp = fields.get('FP').toLowerCase();
  const pct = ['unknown', 'undetermined', 'null', 'n/a'].includes(fp)
    ? null : /^\d{1,3}\s*%?$/.test(fp) ? Number.parseInt(fp, 10) : NaN;
  return {
    action: fields.get('ACTION').toLowerCase().replace(/[\s-]+/g, '_'),
    fp_estimate_pct: pct,
    analyst_note: fields.get('REASON'),
    evidence_ids: fields.get('EVIDENCE').split(/[\s,]+/).filter(Boolean).map(id => id.toUpperCase()),
    next_step: fields.get('NEXT'),
  };
}

function failure(reason) {
  return {
    review_status: 'pending_review',
    analyst_note: reason,
    triage: {
      action: 'analyst_review',
      fp_estimate_pct: null,
      evidence: prepared.evidence_catalog.filter(e => e.kind === 'source_conflict').slice(0, 2),
      next_step: 'Open the Wazuh alert and verify the source event and IOC context.',
      fp_blockers: prepared.fp_blockers,
    },
  };
}

function review() {
  if (!prepared.fits) return failure('The candidate exceeds the configured model context budget.');
  if (reply.error) return failure('Ollama request failed. Inspect the linked n8n execution.');
  if (reply.done_reason === 'length') {
    return failure('The model reached the ' + prepared.output_tokens + '-token response limit.');
  }
  if (reply.model !== prepared.model || reply.done !== true || reply.done_reason !== 'stop' ||
      reply.message?.role !== 'assistant' || typeof reply.message?.content !== 'string') {
    return failure('Ollama returned an incomplete or unexpected response.');
  }
  if (Number.isFinite(reply.prompt_eval_count) &&
      reply.prompt_eval_count + prepared.output_tokens >= prepared.context_tokens) {
    return failure('The reported prompt reached the context budget.');
  }
  const verdict = parseVerdict(reply.message.content);
  if (verdict === null) return failure('Ollama did not return a complete five-field or JSON review.');
  const pct = verdict?.fp_estimate_pct;
  if (!verdict || typeof verdict !== 'object' || Array.isArray(verdict) ||
      Object.keys(verdict).length !== 5 || !actions.has(verdict.action) ||
      !(pct === null || (Number.isInteger(pct) && pct >= 0 && pct <= 100)) ||
      typeof verdict.analyst_note !== 'string' || !verdict.analyst_note.trim() ||
      typeof verdict.next_step !== 'string' || !verdict.next_step.trim() ||
      !Array.isArray(verdict.evidence_ids) || !verdict.evidence_ids.length ||
      !verdict.evidence_ids.every(id => typeof id === 'string' && evidence.has(id))) {
    return failure('The model response does not match the review schema or cites unknown evidence.');
  }
  const conflicts = prepared.evidence_catalog.filter(entry => entry.kind === 'source_conflict');
  const citedEvidence = [...new Set(verdict.evidence_ids)].map(id => evidence.get(id));
  const citedAndRequired = new Map([...conflicts, ...citedEvidence].map(entry => [entry.id, entry]));
  const falsePositiveBlocked = verdict.action === 'likely_false_positive' && prepared.fp_blockers.length > 0;
  const escalationNeedsVerification = verdict.action === 'escalate_to_case' && conflicts.length > 0 &&
    prepared.original.decision?.outcome !== 'malicious';
  const effectiveAction = falsePositiveBlocked || escalationNeedsVerification ? 'analyst_review' : verdict.action;
  const verifySourceEvent = escalationNeedsVerification || (falsePositiveBlocked && conflicts.length > 0);
  const nextStep = verifySourceEvent
    ? 'Verify the source event and the originating process or account in Wazuh. Check the evidence behind the matching MISP attribute before opening a case.'
    : verdict.next_step.trim();
  const estimateUnavailable = conflicts.length > 0 || prepared.original.decision?.analysis_complete !== true;
  return {
    review_status: verdict.action === 'likely_false_positive' ? 'declined' : 'approved',
    analyst_note: verdict.analyst_note.trim(),
    triage: {
      model_action: verdict.action,
      action: effectiveAction,
      model_fp_estimate_pct: pct,
      fp_estimate_pct: estimateUnavailable ? null : pct,
      evidence: [...citedAndRequired.values()].slice(0, 3),
      next_step: nextStep,
      fp_blockers: prepared.fp_blockers,
    },
  };
}

const result = review();
return { json: {
  source_ref: prepared.source_ref,
  review_status: result.review_status,
  analyst_note: result.analyst_note,
  model: prepared.model,
  prompt_version: prepared.prompt_version,
  execution_id: String($execution.id),
  candidate_json: prepared.packet,
  triage_json: JSON.stringify(result.triage),
} };
