// n8n Code node: Prepare TheHive Handoff. Mode: Run Once for All Items.
const labels = new Map([
  ['approved', 'The model recommended analyst review.'],
  ['declined', 'The model recommended withholding the alert. Analyst review is required during the pilot.'],
  ['pending_review', 'Model review is incomplete. Analyst review is required.'],
]);

const actionLabels = new Map([
  ['escalate_to_case', 'Escalate to case'],
  ['analyst_review', 'Analyst review'],
  ['likely_false_positive', 'Likely false positive'],
]);

const responses = $input.all();
const reviewByRef = new Map();
for (const [index, response] of responses.entries()) {
  const review = response.json.llm_review;
  if (!response.json.error && typeof review?.source_ref === 'string' &&
      labels.has(review.status) && typeof review.analyst_note === 'string' &&
      review.analyst_note.trim()) {
    const ref = review.source_ref;
    reviewByRef.set(ref, reviewByRef.has(ref) ? null : { review, index });
  }
}

const emptyDetails = new Set([
  'Inventory reason: Not provided',
  'User: Not present in the normalized event',
  'Signature: Not provided',
  'Command line: Not provided',
  'File path: Not provided',
  'MITRE ATT&CK IDs: None recorded',
  'MITRE tactics: None recorded',
  'MITRE techniques: None recorded',
]);

const candidates = $('Build TheHive Alert').all(0, $runIndex);
return candidates.map(({ json: original }) => {
  const match = reviewByRef.get(original.sourceRef);
  const review = match?.review ?? {
    status: 'pending_review',
    source_ref: original.sourceRef,
    analyst_note: 'The review subworkflow returned no usable result. Inspect the n8n parent execution.',
    model: '',
    prompt_version: '',
    execution_id: '',
  };
  const note = review.analyst_note.replace(/\s+/g, ' ').trim();
  const displayNote = note.length > 400 ? note.slice(0, 397).trimEnd() + '...' : note;
  const triage = review.triage;
  const details = [];
  if (triage && actionLabels.has(triage.action)) {
    details.push('Recommendation: ' + actionLabels.get(triage.action));
    details.push('Escalate to a case now: ' + (triage.action === 'escalate_to_case' ? 'Yes' : 'No'));
    if (triage.model_action !== triage.action && actionLabels.has(triage.model_action)) {
      details.push('Initial model suggestion: ' + actionLabels.get(triage.model_action));
    }
    const pct = triage.fp_estimate_pct;
    details.push('False-positive estimate: ' +
      (Number.isInteger(pct) ? pct + '% (uncalibrated model estimate)' : 'Undetermined'));
    for (const entry of (triage.evidence ?? [])) {
      details.push('Evidence ' + entry.id + ': ' + entry.detail);
    }
    if (triage.next_step) {
      details.push('Next check: ' + triage.next_step.replace(/\s+/g, ' ').trim().slice(0, 300));
    }
    for (const blocker of (triage.fp_blockers ?? [])) {
      details.push('False-positive safeguard: ' + blocker);
    }
  }
  const report = original.description.split(/\r?\n/).filter(line => !emptyDetails.has(line.trim()));
  const cortexLine = report.indexOf('No Cortex results recorded.');
  const skippedCount = original.cortex?.skipped_by_filter?.length ?? 0;
  if (cortexLine >= 0 && skippedCount > 0) {
    report[cortexLine] = 'Observables skipped by the Cortex eligibility filter: ' + skippedCount;
  }
  const description = [
    '[OLLAMA REVIEW]',
    'Status: ' + review.status,
    ...(details.length === 0 ? [labels.get(review.status)] : []),
    ...(review.model ? ['Model: ' + review.model] : []),
    'Reason: ' + displayNote,
    ...details,
    review.execution_id
      ? 'n8n review execution: ' + review.execution_id
      : 'n8n parent execution: ' + $execution.id,
    '',
    ...report,
  ].join('\n');

  const result = {
    json: {
      ...original,
      description,
      tags: [...new Set([...(original.tags ?? []), 'ollama:' + review.status])],
      llm_review: review,
    },
  };
  if (match) result.pairedItem = { item: match.index };
  return result;
});
